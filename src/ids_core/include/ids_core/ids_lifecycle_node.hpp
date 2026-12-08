// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef IDS_CORE_IDS_LIFECYCLE_NODE_HPP
#define IDS_CORE_IDS_LIFECYCLE_NODE_HPP

#include "ids_edge/persistent_audit.hpp"
#include "ids_edge/transports.hpp"
#include "ids_embedded/ids_engine.hpp"
#include "ids_msgs/msg/detection_event.hpp"
#include "ids_msgs/msg/system_status.hpp"
#include "ids_msgs/srv/safety_command.hpp"

#include <diagnostic_msgs/msg/diagnostic_array.hpp>
#include <geometry_msgs/msg/twist.hpp>
#include <nav_msgs/msg/odometry.hpp>
#include <rclcpp/rclcpp.hpp>
#include <rclcpp_lifecycle/lifecycle_node.hpp>
#include <sensor_msgs/msg/imu.hpp>
#include <sensor_msgs/msg/laser_scan.hpp>
#include <visualization_msgs/msg/marker.hpp>

#include <array>
#include <map>
#include <memory>
#include <mutex>
#include <rmw/types.h>
#include <set>
#include <string>
#include <vector>

namespace ids_ros2 {

using CallbackReturn = rclcpp_lifecycle::node_interfaces::LifecycleNodeInterface::CallbackReturn;

class IDSCoreLifecycleNode : public rclcpp_lifecycle::LifecycleNode {
public:
    explicit IDSCoreLifecycleNode(const rclcpp::NodeOptions& options = rclcpp::NodeOptions());
    ~IDSCoreLifecycleNode() override = default;

    CallbackReturn on_configure(const rclcpp_lifecycle::State& prev_state) override;
    CallbackReturn on_activate(const rclcpp_lifecycle::State& prev_state) override;
    CallbackReturn on_deactivate(const rclcpp_lifecycle::State& prev_state) override;
    CallbackReturn on_cleanup(const rclcpp_lifecycle::State& prev_state) override;
    CallbackReturn on_shutdown(const rclcpp_lifecycle::State& prev_state) override;

    [[nodiscard]] ids::IdsState ids_state() const noexcept;
    [[nodiscard]] bool sto_allowed() const noexcept;

private:
    void on_cmd_vel_raw(const geometry_msgs::msg::Twist::SharedPtr msg);
    void on_odom(const nav_msgs::msg::Odometry::SharedPtr msg);
    void on_imu(const sensor_msgs::msg::Imu::SharedPtr msg);
    void on_scan(const sensor_msgs::msg::LaserScan::SharedPtr msg);
    void on_safety_command(const std::shared_ptr<ids_msgs::srv::SafetyCommand::Request> req,
                           std::shared_ptr<ids_msgs::srv::SafetyCommand::Response> res);

    void on_fast_tick();
    void on_slow_tick();
    void check_graph_publisher_policy(uint64_t now_us);
    void drain_events_and_audit();
    void publish_diagnostics(const ids::EngineSnapshot& snap);
    void publish_threat_marker(const ids::EngineSnapshot& snap);

    [[nodiscard]] uint64_t steady_us() const noexcept;

    mutable std::mutex mutex_;
    ids::IdsEngine engine_{};
    std::unique_ptr<ids_edge::PersistentAuditLog> audit_file_{};
    std::unique_ptr<ids_edge::EdgeTransports> edge_transports_{};

    std::set<std::string> allowed_cmd_publishers_{};
    std::set<std::string> allowed_scan_publishers_{};
    std::map<std::string, std::array<uint8_t, RMW_GID_STORAGE_SIZE>> pinned_gids_{};
    bool enforce_publisher_policy_{true};
    bool enforce_gid_pinning_{true};
    std::string auth_token_{};
    uint64_t start_us_{0U};
    bool active_{false};

    rclcpp::Subscription<geometry_msgs::msg::Twist>::SharedPtr cmd_raw_sub_;
    rclcpp::Subscription<nav_msgs::msg::Odometry>::SharedPtr odom_sub_;
    rclcpp::Subscription<sensor_msgs::msg::Imu>::SharedPtr imu_sub_;
    rclcpp::Subscription<sensor_msgs::msg::LaserScan>::SharedPtr scan_sub_;

    rclcpp_lifecycle::LifecyclePublisher<geometry_msgs::msg::Twist>::SharedPtr cmd_safe_pub_;
    rclcpp_lifecycle::LifecyclePublisher<ids_msgs::msg::DetectionEvent>::SharedPtr event_pub_;
    rclcpp_lifecycle::LifecyclePublisher<ids_msgs::msg::SystemStatus>::SharedPtr status_pub_;
    rclcpp_lifecycle::LifecyclePublisher<diagnostic_msgs::msg::DiagnosticArray>::SharedPtr diag_pub_;
    rclcpp_lifecycle::LifecyclePublisher<visualization_msgs::msg::Marker>::SharedPtr marker_pub_;

    rclcpp::Service<ids_msgs::srv::SafetyCommand>::SharedPtr safety_srv_;
    rclcpp::TimerBase::SharedPtr fast_timer_;
    rclcpp::TimerBase::SharedPtr slow_timer_;
};

} // namespace ids_ros2

#endif // IDS_CORE_IDS_LIFECYCLE_NODE_HPP
