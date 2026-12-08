// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include <nav_msgs/msg/odometry.hpp>
#include <rclcpp/rclcpp.hpp>

#include <chrono>

// Injects stealthy persistent odometry bias (+0.32 m/s) while keeping rates normal
// to test Tier 2 Kalman Chi-Square & CUSUM Drift detectors.
class StealthDriftNode : public rclcpp::Node {
public:
    StealthDriftNode() : Node("stealth_drift_node") {
        declare_parameter("duration_sec", 4.0);
        declare_parameter("bias_vx", -0.35);
        duration_sec_ = get_parameter("duration_sec").as_double();
        bias_vx_ = get_parameter("bias_vx").as_double();

        rclcpp::QoS qos(10);
        qos.best_effort();
        pub_ = create_publisher<nav_msgs::msg::Odometry>("/odom", qos);
        start_ = std::chrono::steady_clock::now();

        timer_ = create_wall_timer(std::chrono::milliseconds(50), [this]() {
            const double elapsed =
                std::chrono::duration<double>(std::chrono::steady_clock::now() - start_).count();
            if (elapsed > duration_sec_) {
                timer_->cancel();
                rclcpp::shutdown();
                return;
            }
            nav_msgs::msg::Odometry msg{};
            msg.header.stamp = now();
            msg.header.frame_id = "odom";
            msg.child_frame_id = "base_link";
            msg.twist.twist.linear.x = bias_vx_;
            msg.twist.twist.angular.z = 0.0;
            pub_->publish(msg);
        });
    }

private:
    rclcpp::Publisher<nav_msgs::msg::Odometry>::SharedPtr pub_;
    rclcpp::TimerBase::SharedPtr timer_;
    std::chrono::steady_clock::time_point start_;
    double duration_sec_{4.0};
    double bias_vx_{-0.35};
};

int main(int argc, char** argv) {
    rclcpp::init(argc, argv);
    rclcpp::spin(std::make_shared<StealthDriftNode>());
    rclcpp::shutdown();
    return 0;
}
