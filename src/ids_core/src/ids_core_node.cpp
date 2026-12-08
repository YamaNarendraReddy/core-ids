// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_core/ids_lifecycle_node.hpp"

#include <lifecycle_msgs/msg/state.hpp>
#include <rclcpp/rclcpp.hpp>

int main(int argc, char* argv[]) {
    rclcpp::init(argc, argv);
    auto node = std::make_shared<ids_ros2::IDSCoreLifecycleNode>();

    const bool auto_activate = node->declare_parameter("auto_activate", true);
    if (auto_activate) {
        if (node->configure().id() != lifecycle_msgs::msg::State::PRIMARY_STATE_INACTIVE ||
            node->activate().id() != lifecycle_msgs::msg::State::PRIMARY_STATE_ACTIVE) {
            RCLCPP_FATAL(node->get_logger(), "Failed to auto-activate IDS Lifecycle node");
            rclcpp::shutdown();
            return 1;
        }
    }

    rclcpp::executors::MultiThreadedExecutor exec;
    exec.add_node(node->get_node_base_interface());
    exec.spin();
    rclcpp::shutdown();
    return 0;
}
