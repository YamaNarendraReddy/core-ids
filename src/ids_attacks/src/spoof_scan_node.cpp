// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include <rclcpp/rclcpp.hpp>
#include <sensor_msgs/msg/laser_scan.hpp>

#include <chrono>
#include <cmath>
#include <limits>

class SpoofScanNode : public rclcpp::Node {
public:
    SpoofScanNode() : Node("spoof_scan_node") {
        declare_parameter("mode", std::string("wall")); // wall | blind
        declare_parameter("duration_sec", 4.0);
        mode_ = get_parameter("mode").as_string();
        duration_sec_ = get_parameter("duration_sec").as_double();

        rclcpp::QoS qos(10);
        qos.best_effort();
        pub_ = create_publisher<sensor_msgs::msg::LaserScan>("/scan", qos);
        start_ = std::chrono::steady_clock::now();

        timer_ = create_wall_timer(std::chrono::milliseconds(100), [this]() {
            const double elapsed =
                std::chrono::duration<double>(std::chrono::steady_clock::now() - start_).count();
            if (elapsed > duration_sec_) {
                timer_->cancel();
                rclcpp::shutdown();
                return;
            }
            sensor_msgs::msg::LaserScan msg{};
            msg.header.stamp = now();
            msg.header.frame_id = "lidar_link";
            msg.angle_min = 0.0F;
            msg.angle_max = static_cast<float>(2.0 * M_PI);
            msg.angle_increment = static_cast<float>(2.0 * M_PI / 360.0);
            msg.range_min = 0.05F;
            msg.range_max = 12.0F;
            msg.ranges.resize(360, (mode_ == "blind")
                                       ? std::numeric_limits<float>::infinity()
                                       : 0.25F);
            pub_->publish(msg);
        });
    }

private:
    rclcpp::Publisher<sensor_msgs::msg::LaserScan>::SharedPtr pub_;
    rclcpp::TimerBase::SharedPtr timer_;
    std::chrono::steady_clock::time_point start_;
    std::string mode_{"wall"};
    double duration_sec_{4.0};
};

int main(int argc, char** argv) {
    rclcpp::init(argc, argv);
    rclcpp::spin(std::make_shared<SpoofScanNode>());
    rclcpp::shutdown();
    return 0;
}
