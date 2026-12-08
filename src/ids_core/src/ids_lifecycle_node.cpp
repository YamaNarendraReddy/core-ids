// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_core/ids_lifecycle_node.hpp"
#include "ids_embedded/can_guard.hpp"
#include "ids_embedded/sha256_hmac.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstring>

using namespace std::chrono_literals;

namespace ids_ros2 {

namespace {

void split_csv_into_set(const std::string& csv, std::set<std::string>& out) {
    out.clear();
    size_t start = 0U;
    while (start <= csv.size()) {
        const size_t comma = csv.find(',', start);
        const std::string item =
            (comma == std::string::npos) ? csv.substr(start) : csv.substr(start, comma - start);
        if (!item.empty()) {
            out.insert(item);
        }
        if (comma == std::string::npos) {
            break;
        }
        start = comma + 1U;
    }
}

} // namespace

IDSCoreLifecycleNode::IDSCoreLifecycleNode(const rclcpp::NodeOptions& options)
    : rclcpp_lifecycle::LifecycleNode("ids_core_node", options) {
    declare_parameter("platform_type", std::string("uav"));
    declare_parameter("dos_threshold", 100);
    declare_parameter("max_linear_vel", 1.0);
    declare_parameter("max_angular_vel", 2.5);
    declare_parameter("max_climb_rate", 2.5);
    declare_parameter("max_tilt_angle", 0.61);
    declare_parameter("kalman_chi2_threshold", 11.34);
    declare_parameter("auto_mitigate", true);
    declare_parameter("require_heartbeat", false);
    declare_parameter("audit_log_path", std::string("ids_audit.log"));
    declare_parameter("enforce_publisher_policy", true);
    declare_parameter("enforce_gid_pinning", true);
    declare_parameter("allowed_cmd_publishers", std::string("drone_patrol_node,teleop_twist_keyboard"));
    declare_parameter("allowed_scan_publishers", std::string("drone_kinematics_sim,gz_bridge,rplidar_node"));
    declare_parameter("auth_token", std::string(""));
    declare_parameter("hmac_key_file", std::string(""));
    declare_parameter("strict_keys", true);
    declare_parameter("can_rules_csv", std::string(""));
    declare_parameter("edge_udp_rx_port", 8889);
    declare_parameter("edge_udp_tx_ip", std::string("127.0.0.1"));
    declare_parameter("edge_udp_tx_port", 8888);
    declare_parameter("edge_uart_device", std::string(""));
    declare_parameter("edge_can_interface", std::string(""));
}

uint64_t IDSCoreLifecycleNode::steady_us() const noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

CallbackReturn IDSCoreLifecycleNode::on_configure(const rclcpp_lifecycle::State& /*prev_state*/) {
    std::lock_guard<std::mutex> lock(mutex_);

    ids::IdsConfig cfg{};
    const auto platform = get_parameter("platform_type").as_string();
    cfg.platform = (platform == "uav") ? ids::PlatformKind::kUav : ids::PlatformKind::kGroundAgv;
    cfg.dos_rate_hz = static_cast<uint32_t>(std::max(1L, get_parameter("dos_threshold").as_int()));
    cfg.max_linear_vel_mps = static_cast<float>(get_parameter("max_linear_vel").as_double());
    cfg.max_angular_vel_rps = static_cast<float>(get_parameter("max_angular_vel").as_double());
    cfg.max_climb_rate_mps = static_cast<float>(get_parameter("max_climb_rate").as_double());
    cfg.max_tilt_rad = static_cast<float>(get_parameter("max_tilt_angle").as_double());
    cfg.kalman_chi2_threshold = static_cast<float>(get_parameter("kalman_chi2_threshold").as_double());
    cfg.auto_mitigate = get_parameter("auto_mitigate").as_bool();
    cfg.require_heartbeat = get_parameter("require_heartbeat").as_bool();

    enforce_publisher_policy_ = get_parameter("enforce_publisher_policy").as_bool();
    enforce_gid_pinning_ = get_parameter("enforce_gid_pinning").as_bool();
    split_csv_into_set(get_parameter("allowed_cmd_publishers").as_string(), allowed_cmd_publishers_);
    split_csv_into_set(get_parameter("allowed_scan_publishers").as_string(), allowed_scan_publishers_);
    pinned_gids_.clear();

    const bool strict_keys = get_parameter("strict_keys").as_bool();
    const auto hmac_key_file = get_parameter("hmac_key_file").as_string();
    std::string key_src;
    std::string key_err;
    if (!ids_edge::load_configured_master_key(hmac_key_file, cfg, strict_keys, key_src, key_err)) {
        RCLCPP_ERROR(get_logger(), "HMAC key provisioning failed: %s", key_err.c_str());
        return CallbackReturn::FAILURE;
    }
    if (key_src == "DEV_DEFAULT") {
        RCLCPP_WARN(get_logger(), "Using dev/simulation default HMAC key (set hmac_key_file or IDS_HMAC_KEY_HEX in production)");
    } else if (key_src == "KEY_FILE_WEAK_PERMS") {
        RCLCPP_WARN(get_logger(), "HMAC key file has group/world permissions — recommend chmod 600");
    }

    auth_token_ = get_parameter("auth_token").as_string();
    if (const char* env_tok = std::getenv("IDS_SAFETY_TOKEN")) {
        if (*env_tok != '\0') {
            auth_token_ = env_tok;
        }
    }
    if (auth_token_.empty()) {
        RCLCPP_ERROR(get_logger(), "Refusing empty auth_token — fail closed");
        return CallbackReturn::FAILURE;
    }
    engine_.set_local_node_id(0x0001U);
    engine_.configure(cfg);
    engine_.reset(1U);
    // If a strict-key operator explicitly runs with the dev default key, keep
    // remote ARM/REARM unable to re-enable actuators until a real key is set.
    engine_.set_key_provisioned(!strict_keys || key_src != "DEV_DEFAULT");
    ids::load_default_can_rules(engine_.can_guard());
    const auto can_rules_csv = get_parameter("can_rules_csv").as_string();
    if (!can_rules_csv.empty()) {
        (void)ids::load_can_rules_csv(can_rules_csv.c_str(), engine_.can_guard());
    }

    const auto audit_path = get_parameter("audit_log_path").as_string();
    audit_file_ = std::make_unique<ids_edge::PersistentAuditLog>(audit_path, engine_.audit_key());
    uint32_t epoch = 1U;
    if (!audit_file_->open_and_seed(engine_.audit_ledger(), epoch)) {
        RCLCPP_ERROR(get_logger(), "Audit log integrity error at '%s' — refusing configure", audit_path.c_str());
        return CallbackReturn::FAILURE;
    }

    edge_transports_ = std::make_unique<ids_edge::EdgeTransports>();
    const int udp_rx = static_cast<int>(get_parameter("edge_udp_rx_port").as_int());
    const auto udp_tx_ip = get_parameter("edge_udp_tx_ip").as_string();
    const int udp_tx_port = static_cast<int>(get_parameter("edge_udp_tx_port").as_int());
    if (udp_rx > 0) {
        (void)edge_transports_->open_udp(
            static_cast<uint16_t>(udp_rx), udp_tx_ip, static_cast<uint16_t>(udp_tx_port));
    }
    const auto uart_dev = get_parameter("edge_uart_device").as_string();
    if (!uart_dev.empty()) {
        (void)edge_transports_->open_uart(uart_dev);
    }
    const auto can_iface = get_parameter("edge_can_interface").as_string();
    if (!can_iface.empty()) {
        (void)edge_transports_->open_can(can_iface);
    }

    auto sensor_qos = rclcpp::QoS(10).best_effort();
    auto reliable_qos = rclcpp::QoS(20).reliable();

    cmd_raw_sub_ = create_subscription<geometry_msgs::msg::Twist>(
        "/cmd_vel_raw", reliable_qos,
        std::bind(&IDSCoreLifecycleNode::on_cmd_vel_raw, this, std::placeholders::_1));
    odom_sub_ = create_subscription<nav_msgs::msg::Odometry>(
        "/odom", sensor_qos,
        std::bind(&IDSCoreLifecycleNode::on_odom, this, std::placeholders::_1));
    imu_sub_ = create_subscription<sensor_msgs::msg::Imu>(
        "/imu", sensor_qos,
        std::bind(&IDSCoreLifecycleNode::on_imu, this, std::placeholders::_1));
    scan_sub_ = create_subscription<sensor_msgs::msg::LaserScan>(
        "/scan", sensor_qos,
        std::bind(&IDSCoreLifecycleNode::on_scan, this, std::placeholders::_1));

    // Safety-gated actuator output lives on a dedicated private topic. The
    // plant/actuator bridge MUST subscribe here; a rogue publisher on the
    // legacy /cmd_vel topic can therefore never command the plant directly.
    cmd_safe_pub_ = create_publisher<geometry_msgs::msg::Twist>("/cmd_vel_safe", reliable_qos);
    event_pub_ = create_publisher<ids_msgs::msg::DetectionEvent>("/ids/events", reliable_qos);
    status_pub_ = create_publisher<ids_msgs::msg::SystemStatus>("/ids/status", reliable_qos);
    diag_pub_ = create_publisher<diagnostic_msgs::msg::DiagnosticArray>("/diagnostics", reliable_qos);
    marker_pub_ = create_publisher<visualization_msgs::msg::Marker>("/ids/threat_marker", 10);

    safety_srv_ = create_service<ids_msgs::srv::SafetyCommand>(
        "/ids/safety_command",
        std::bind(&IDSCoreLifecycleNode::on_safety_command, this, std::placeholders::_1, std::placeholders::_2));

    RCLCPP_INFO(get_logger(),
                "Configured Lifecycle IDS | platform=%s | epoch=%u | SafetyGate=/cmd_vel_raw->/cmd_vel_safe",
                platform.c_str(),
                epoch);
    return CallbackReturn::SUCCESS;
}

CallbackReturn IDSCoreLifecycleNode::on_activate(const rclcpp_lifecycle::State& /*prev_state*/) {
    std::lock_guard<std::mutex> lock(mutex_);
    cmd_safe_pub_->on_activate();
    event_pub_->on_activate();
    status_pub_->on_activate();
    diag_pub_->on_activate();
    marker_pub_->on_activate();

    start_us_ = steady_us();
    engine_.arm(start_us_);
    active_ = true;

    ids::wire::WireFrame sync_wf{};
    sync_wf.msg_type = ids::wire::WireMsgType::kSessionSync;
    sync_wf.node_id = engine_.local_node_id();
    sync_wf.seq_num = engine_.next_tx_seq();
    sync_wf.timestamp_us = start_us_;
    sync_wf.payload_len = ids::wire::pack_session_sync(
        engine_.audit_ledger().boot_epoch(), engine_.peek_tx_seq(), 0ULL,
        sync_wf.payload.data(), sync_wf.payload.size());
    if (edge_transports_) {
        edge_transports_->broadcast_wire_frame(sync_wf, engine_.prepared_wire_key());
    }

    ids::wire::WireFrame arm_wf{};
    arm_wf.msg_type = ids::wire::WireMsgType::kArm;
    arm_wf.node_id = engine_.local_node_id();
    arm_wf.seq_num = engine_.next_tx_seq();
    arm_wf.timestamp_us = start_us_;
    if (edge_transports_) {
        edge_transports_->broadcast_wire_frame(arm_wf, engine_.prepared_wire_key());
    }

    fast_timer_ = create_wall_timer(20ms, std::bind(&IDSCoreLifecycleNode::on_fast_tick, this));
    slow_timer_ = create_wall_timer(500ms, std::bind(&IDSCoreLifecycleNode::on_slow_tick, this));
    RCLCPP_INFO(get_logger(), "IDS Lifecycle ACTIVE — Monitoring & Safety Gate armed.");
    return CallbackReturn::SUCCESS;
}

CallbackReturn IDSCoreLifecycleNode::on_deactivate(const rclcpp_lifecycle::State& /*prev_state*/) {
    std::lock_guard<std::mutex> lock(mutex_);
    active_ = false;
    if (fast_timer_) {
        fast_timer_->cancel();
    }
    if (slow_timer_) {
        slow_timer_->cancel();
    }
    engine_.trigger_estop(steady_us(), "Lifecycle deactivated -> fail-closed STOP");
    geometry_msgs::msg::Twist stop_msg{};
    if (cmd_safe_pub_ && cmd_safe_pub_->is_activated()) {
        cmd_safe_pub_->publish(stop_msg);
    }
    if (audit_file_) {
        audit_file_->flush();
    }

    cmd_safe_pub_->on_deactivate();
    event_pub_->on_deactivate();
    status_pub_->on_deactivate();
    diag_pub_->on_deactivate();
    marker_pub_->on_deactivate();
    return CallbackReturn::SUCCESS;
}

CallbackReturn IDSCoreLifecycleNode::on_cleanup(const rclcpp_lifecycle::State& /*prev_state*/) {
    std::lock_guard<std::mutex> lock(mutex_);
    fast_timer_.reset();
    slow_timer_.reset();
    safety_srv_.reset();
    cmd_raw_sub_.reset();
    odom_sub_.reset();
    imu_sub_.reset();
    scan_sub_.reset();
    cmd_safe_pub_.reset();
    event_pub_.reset();
    status_pub_.reset();
    diag_pub_.reset();
    marker_pub_.reset();
    edge_transports_.reset();
    audit_file_.reset();
    return CallbackReturn::SUCCESS;
}

CallbackReturn IDSCoreLifecycleNode::on_shutdown(const rclcpp_lifecycle::State& prev_state) {
    (void)on_deactivate(prev_state);
    (void)on_cleanup(prev_state);
    return CallbackReturn::SUCCESS;
}

ids::IdsState IDSCoreLifecycleNode::ids_state() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return engine_.state();
}

bool IDSCoreLifecycleNode::sto_allowed() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return engine_.sto_allow_actuators();
}

void IDSCoreLifecycleNode::on_cmd_vel_raw(const geometry_msgs::msg::Twist::SharedPtr msg) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!active_) {
        return;
    }
    const uint64_t now = steady_us();
    const ids::TelemetryCommand raw_cmd{
        now,
        static_cast<float>(msg->linear.x),
        static_cast<float>(msg->linear.y),
        static_cast<float>(msg->linear.z),
        static_cast<float>(msg->angular.x),
        static_cast<float>(msg->angular.y),
        static_cast<float>(msg->angular.z)};

    engine_.on_command(raw_cmd, now);
    const ids::TelemetryCommand gated = engine_.filter_actuator_command(raw_cmd);

    geometry_msgs::msg::Twist safe_twist{};
    safe_twist.linear.x = gated.linear_x;
    safe_twist.linear.y = gated.linear_y;
    safe_twist.linear.z = gated.linear_z;
    safe_twist.angular.x = gated.angular_x;
    safe_twist.angular.y = gated.angular_y;
    safe_twist.angular.z = gated.angular_z;
    cmd_safe_pub_->publish(safe_twist);

    drain_events_and_audit();
}

void IDSCoreLifecycleNode::on_odom(const nav_msgs::msg::Odometry::SharedPtr msg) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!active_) {
        return;
    }
    const uint64_t now = steady_us();
    engine_.on_odometry(
        ids::OdometrySample{
            now,
            static_cast<float>(msg->twist.twist.linear.x),
            static_cast<float>(msg->twist.twist.linear.y),
            static_cast<float>(msg->twist.twist.linear.z),
            static_cast<float>(msg->twist.twist.angular.z)},
        now);
}

void IDSCoreLifecycleNode::on_imu(const sensor_msgs::msg::Imu::SharedPtr msg) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!active_) {
        return;
    }
    const uint64_t now = steady_us();
    // Extract roll & pitch from quaternion
    const double qx = msg->orientation.x;
    const double qy = msg->orientation.y;
    const double qz = msg->orientation.z;
    const double qw = msg->orientation.w;
    const double sinr = 2.0 * (qw * qx + qy * qz);
    const double cosr = 1.0 - 2.0 * (qx * qx + qy * qy);
    const float roll = static_cast<float>(std::atan2(sinr, cosr));
    const double sinp = std::clamp(2.0 * (qw * qy - qz * qx), -1.0, 1.0);
    const float pitch = static_cast<float>(std::asin(sinp));

    engine_.on_imu(
        ids::ImuSample{
            now,
            static_cast<float>(msg->angular_velocity.x),
            static_cast<float>(msg->angular_velocity.y),
            static_cast<float>(msg->angular_velocity.z),
            static_cast<float>(msg->linear_acceleration.x),
            static_cast<float>(msg->linear_acceleration.y),
            static_cast<float>(msg->linear_acceleration.z),
            roll,
            pitch},
        now);
    drain_events_and_audit();
}

void IDSCoreLifecycleNode::on_scan(const sensor_msgs::msg::LaserScan::SharedPtr msg) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!active_) {
        return;
    }
    const uint64_t now = steady_us();
    engine_.on_scan_ranges(
        msg->ranges.data(), msg->ranges.size(), msg->range_min, msg->range_max, now);
    drain_events_and_audit();
}

void IDSCoreLifecycleNode::on_safety_command(
    const std::shared_ptr<ids_msgs::srv::SafetyCommand::Request> req,
    std::shared_ptr<ids_msgs::srv::SafetyCommand::Response> res) {
    std::lock_guard<std::mutex> lock(mutex_);
    const bool token_ok =
        (req->auth_token.size() == auth_token_.size()) &&
        ids::crypto::constant_time_equal(
            reinterpret_cast<const uint8_t*>(req->auth_token.data()),
            reinterpret_cast<const uint8_t*>(auth_token_.data()),
            auth_token_.size());

    if (!token_ok) {
        res->accepted = false;
        res->current_state = ids::to_string(engine_.state());
        res->message = "Authentication failed";
        RCLCPP_WARN(get_logger(), "Rejected unauthorized SafetyCommand '%s'", req->action.c_str());
        return;
    }

    const uint64_t now = steady_us();
    ids::wire::WireFrame wf{};
    wf.node_id = engine_.local_node_id();
    wf.seq_num = engine_.next_tx_seq();
    wf.timestamp_us = now;

    if (req->action == "ESTOP") {
        engine_.trigger_estop(now, req->reason.empty() ? "Authenticated Operator E-STOP" : req->reason.c_str());
        wf.msg_type = ids::wire::WireMsgType::kSafeStop;
        if (edge_transports_) {
            edge_transports_->broadcast_wire_frame(wf, engine_.prepared_wire_key());
        }
        geometry_msgs::msg::Twist stop_msg{};
        if (cmd_safe_pub_ && cmd_safe_pub_->is_activated()) {
            cmd_safe_pub_->publish(stop_msg);
        }
        res->accepted = true;
        res->message = "SAFE_STOP latched";
    } else if (req->action == "REARM") {
        res->accepted = engine_.rearm(now, true);
        wf.msg_type = ids::wire::WireMsgType::kRearm;
        if (edge_transports_) {
            edge_transports_->broadcast_wire_frame(wf, engine_.prepared_wire_key());
        }
        res->message = res->accepted ? "Re-armed to MONITORING"
                                     : ((engine_.state() == ids::IdsState::kFaultLock)
                                            ? "Rearm denied: hardware FAULT_LOCK active"
                                            : "Rearm denied");
    } else if (req->action == "ARM") {
        engine_.arm(now);
        wf.msg_type = ids::wire::WireMsgType::kArm;
        if (edge_transports_) {
            edge_transports_->broadcast_wire_frame(wf, engine_.prepared_wire_key());
        }
        res->accepted = (engine_.state() != ids::IdsState::kFaultLock);
        res->message = res->accepted ? "Armed" : "Blocked: hardware FAULT_LOCK active";
    } else {
        res->accepted = false;
        res->message = "Unknown action (use ARM|ESTOP|REARM)";
    }

    drain_events_and_audit();
    if (audit_file_) {
        audit_file_->flush();
    }
    res->current_state = ids::to_string(engine_.state());
}

void IDSCoreLifecycleNode::on_fast_tick() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!active_) {
        return;
    }
    const uint64_t now = steady_us();
    if (edge_transports_) {
        edge_transports_->poll_all(engine_, now);
    }
    engine_.tick(now);

    if (!engine_.sto_allow_actuators()) {
        geometry_msgs::msg::Twist stop_msg{};
        if (engine_.config().platform == ids::PlatformKind::kUav &&
            engine_.state() == ids::IdsState::kSafeStop) {
            stop_msg.linear.z = -0.2;
        }
        cmd_safe_pub_->publish(stop_msg);
    }
    drain_events_and_audit();
}

void IDSCoreLifecycleNode::check_graph_publisher_policy(uint64_t now_us) {
    if (!enforce_publisher_policy_) {
        return;
    }
    auto check_topic = [&](const std::string& topic,
                           const std::set<std::string>& allowlist,
                           bool self_only) {
        if (allowlist.empty() && !self_only) {
            return;
        }
        const auto pubs = get_publishers_info_by_topic(topic);
        for (const auto& info : pubs) {
            const std::string& node_name = info.node_name();
            // The safety-gated output publisher is our own endpoint. Name alone
            // is spoofable, so we do NOT skip it before GID pinning: a second
            // endpoint claiming this name trips the GID-spoof check below.
            const bool is_self_endpoint = (node_name == get_name());
            if (!is_self_endpoint && (self_only || allowlist.find(node_name) == allowlist.end())) {
                char detail_buf[ids::kMaxDetailLen]{};
                std::snprintf(detail_buf,
                              sizeof(detail_buf),
                              "Unauthorized DDS publisher '%s' on %s",
                              node_name.c_str(),
                              topic.c_str());
                engine_.trigger_security_estop(now_us,
                                               ids::AttackType::kRoguePublisher,
                                               ids::DetectionTier::kTier1Deterministic,
                                               topic.c_str(),
                                               detail_buf);
                drain_events_and_audit();
                return;
            }
            if (enforce_gid_pinning_) {
                const std::string key = topic + "::" + node_name;
                const auto& gid = info.endpoint_gid();
                auto it = pinned_gids_.find(key);
                if (it == pinned_gids_.end()) {
                    pinned_gids_.emplace(key, gid);
                } else if (it->second != gid) {
                    // A new GID is only a spoof if the previously pinned
                    // endpoint is still alive alongside it. If the old GID is
                    // gone, the publisher legitimately restarted, so re-pin.
                    bool pinned_still_present = false;
                    for (const auto& other : pubs) {
                        if (other.node_name() == node_name &&
                            other.endpoint_gid() == it->second) {
                            pinned_still_present = true;
                            break;
                        }
                    }
                    if (!pinned_still_present) {
                        RCLCPP_WARN(get_logger(),
                                    "Publisher '%s' on %s restarted (GID changed) — re-pinning",
                                    node_name.c_str(),
                                    topic.c_str());
                        it->second = gid;
                        continue;
                    }
                    char detail_buf[ids::kMaxDetailLen]{};
                    std::snprintf(detail_buf,
                                  sizeof(detail_buf),
                                  "DDS GID spoof on '%s' (%s)",
                                  node_name.c_str(),
                                  topic.c_str());
                    engine_.trigger_security_estop(now_us,
                                                   ids::AttackType::kRoguePublisher,
                                                   ids::DetectionTier::kTier1Deterministic,
                                                   topic.c_str(),
                                                   detail_buf);
                    drain_events_and_audit();
                    return;
                }
            }
        }
    };

    static const std::set<std::string> kSelfOnly{};
    check_topic("/cmd_vel_raw", allowed_cmd_publishers_, false);
    // Legacy/raw actuator topics: no external publisher is legitimate. These
    // are policed so a direct injection is detected and audited even though the
    // plant only consumes /cmd_vel_safe.
    check_topic("/cmd_vel", kSelfOnly, true);
    check_topic("/cmd_vel_safe", kSelfOnly, true);
    check_topic("/scan", allowed_scan_publishers_, false);
}

void IDSCoreLifecycleNode::on_slow_tick() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!active_) {
        return;
    }
    const uint64_t now_us = steady_us();
    check_graph_publisher_policy(now_us);

    if (edge_transports_) {
        ids::wire::WireFrame hb{};
        hb.msg_type = ids::wire::WireMsgType::kHeartbeat;
        hb.node_id = engine_.local_node_id();
        hb.seq_num = engine_.next_tx_seq();
        hb.timestamp_us = now_us;
        edge_transports_->broadcast_wire_frame(hb, engine_.prepared_wire_key());
    }

    const auto snap = engine_.snapshot(now_us);
    ids_msgs::msg::SystemStatus st{};
    st.stamp = now();
    st.state = ids::to_string(snap.state);
    st.sto_allow_actuators = snap.sto_allow_actuators;
    st.cmd_vel_rate = snap.cmd_rate_hz;
    st.scan_rate = snap.scan_rate_hz;
    st.odom_rate = snap.odom_rate_hz;
    st.can_rate = snap.can_rate_hz;
    st.kalman_chi2 = snap.last_chi2_score;
    st.cusum_score = snap.last_cusum_score;
    st.total_alerts = snap.total_alerts;
    st.wire_rejected = snap.total_wire_rejected;
    st.platform_type = ids::to_string(engine_.config().platform);
    status_pub_->publish(st);

    publish_diagnostics(snap);
    publish_threat_marker(snap);
    drain_events_and_audit();
}

void IDSCoreLifecycleNode::drain_events_and_audit() {
    ids::DetectionEvent ev{};
    while (engine_.pop_event(ev)) {
        RCLCPP_ERROR(get_logger(),
                     "[ALERT T%u] %s | src=%s | metric=%.2f > %.2f | %s",
                     static_cast<unsigned int>(ev.tier),
                     ids::to_string(ev.attack_type),
                     ev.source.data(),
                     ev.metric_value,
                     ev.threshold,
                     ev.detail.data());

        ids_msgs::msg::DetectionEvent msg{};
        msg.stamp = now();
        msg.attack_type = ids::to_string(ev.attack_type);
        msg.tier = static_cast<uint8_t>(ev.tier);
        msg.severity = static_cast<uint8_t>(ev.severity);
        msg.confidence = ev.confidence;
        msg.source_topic = ev.source.data();
        msg.target_platform = ids::to_string(engine_.config().platform);
        msg.metric_value = ev.metric_value;
        msg.threshold = ev.threshold;
        msg.detail = ev.detail.data();
        event_pub_->publish(msg);

        if (edge_transports_ && ev.source[0] != '\0' &&
            std::strncmp(ev.source.data(), "edge_mcu", 8U) != 0) {
            ids::wire::WireFrame wf{};
            wf.msg_type = ids::wire::WireMsgType::kSafeStop;
            wf.node_id = engine_.local_node_id();
            wf.seq_num = engine_.next_tx_seq();
            wf.timestamp_us = ev.timestamp_us;
            if (!engine_.sto_allow_actuators()) {
                edge_transports_->broadcast_wire_frame(wf, engine_.prepared_wire_key());
            }
        }
    }
}

void IDSCoreLifecycleNode::publish_diagnostics(const ids::EngineSnapshot& snap) {
    diagnostic_msgs::msg::DiagnosticArray arr{};
    arr.header.stamp = now();
    diagnostic_msgs::msg::DiagnosticStatus ds{};
    ds.name = "ids_core_node: Safety & Intrusion Monitor";
    ds.hardware_id = ids::to_string(engine_.config().platform);

    if (snap.state == ids::IdsState::kSafeStop || snap.state == ids::IdsState::kFaultLock) {
        ds.level = diagnostic_msgs::msg::DiagnosticStatus::ERROR;
    } else if (snap.state == ids::IdsState::kDegraded) {
        ds.level = diagnostic_msgs::msg::DiagnosticStatus::WARN;
    } else {
        ds.level = diagnostic_msgs::msg::DiagnosticStatus::OK;
    }
    ds.message = std::string("State=") + ids::to_string(snap.state) +
                 (snap.sto_allow_actuators ? " STO=ALLOW" : " STO=CUT");

    auto kv = [](const std::string& k, const std::string& v) {
        diagnostic_msgs::msg::KeyValue item;
        item.key = k;
        item.value = v;
        return item;
    };
    ds.values.push_back(kv("cmd_rate_hz", std::to_string(snap.cmd_rate_hz)));
    ds.values.push_back(kv("can_rate_hz", std::to_string(snap.can_rate_hz)));
    ds.values.push_back(kv("kalman_chi2", std::to_string(snap.last_chi2_score)));
    ds.values.push_back(kv("total_alerts", std::to_string(snap.total_alerts)));
    arr.status.push_back(ds);
    diag_pub_->publish(arr);
}

void IDSCoreLifecycleNode::publish_threat_marker(const ids::EngineSnapshot& snap) {
    visualization_msgs::msg::Marker marker{};
    marker.header.frame_id = "base_link";
    marker.header.stamp = now();
    marker.ns = "threat_aura";
    marker.id = 0;
    marker.type = visualization_msgs::msg::Marker::SPHERE;
    marker.action = visualization_msgs::msg::Marker::ADD;
    marker.pose.orientation.w = 1.0;
    marker.scale.x = 1.0;
    marker.scale.y = 1.0;
    marker.scale.z = 1.0;

    if (snap.state == ids::IdsState::kSafeStop || snap.state == ids::IdsState::kFaultLock) {
        marker.color.r = 1.0F;
        marker.color.a = 0.75F;
    } else if (snap.state == ids::IdsState::kDegraded) {
        marker.color.r = 1.0F;
        marker.color.g = 0.6F;
        marker.color.a = 0.6F;
    } else {
        marker.color.a = 0.0F;
    }
    marker_pub_->publish(marker);
}

} // namespace ids_ros2
