// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include <geometry_msgs/msg/twist.hpp>
#include <rclcpp/rclcpp.hpp>

#include <chrono>

class RogueCmdNode : public rclcpp::Node {
public:
    RogueCmdNode() : Node("rogue_cmd_node") {
        declare_parameter("duration_sec", 4.0);
        declare_parameter("linear_x", 3.5);
        duration_sec_ = get_parameter("duration_sec").as_double();
        linear_x_ = get_parameter("linear_x").as_double();

        pub_ = create_publisher<geometry_msgs::msg::Twist>("/cmd_vel_raw", 10);
        start_ = std::chrono::steady_clock::now();
        timer_ = create_wall_timer(std::chrono::milliseconds(100), [this]() {
            const auto now = std::chrono::steady_clock::now();
            if (!attack_started_) {
                // DDS matching is asynchronous: under CI load, discovery can
                // take longer than a short duration_sec. Don't burn the
                // attack window before the victim subscription is matched,
                // or every message is published to nobody and the run exits
                // undetected. Cap the wait so the node still terminates
                // promptly when no subscriber ever appears.
                if (pub_->get_subscription_count() == 0) {
                    if (std::chrono::duration<double>(now - start_).count() > 15.0) {
                        timer_->cancel();
                        rclcpp::shutdown();
                    }
                    return;
                }
                attack_started_ = true;
                attack_start_ = now;
            }
            const double elapsed =
                std::chrono::duration<double>(now - attack_start_).count();
            if (elapsed > duration_sec_) {
                timer_->cancel();
                rclcpp::shutdown();
                return;
            }
            geometry_msgs::msg::Twist msg{};
            msg.linear.x = linear_x_;
            msg.angular.z = 3.2;
            pub_->publish(msg);
        });
    }

private:
    rclcpp::Publisher<geometry_msgs::msg::Twist>::SharedPtr pub_;
    rclcpp::TimerBase::SharedPtr timer_;
    std::chrono::steady_clock::time_point start_;
    std::chrono::steady_clock::time_point attack_start_;
    bool attack_started_{false};
    double duration_sec_{4.0};
    double linear_x_{3.5};
};

int main(int argc, char** argv) {
    rclcpp::init(argc, argv);
    rclcpp::spin(std::make_shared<RogueCmdNode>());
    rclcpp::shutdown();
    return 0;
}
