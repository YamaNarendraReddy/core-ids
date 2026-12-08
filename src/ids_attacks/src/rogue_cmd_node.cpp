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
            const double elapsed =
                std::chrono::duration<double>(std::chrono::steady_clock::now() - start_).count();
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
    double duration_sec_{4.0};
    double linear_x_{3.5};
};

int main(int argc, char** argv) {
    rclcpp::init(argc, argv);
    rclcpp::spin(std::make_shared<RogueCmdNode>());
    rclcpp::shutdown();
    return 0;
}
