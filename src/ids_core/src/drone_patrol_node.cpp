// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include <geometry_msgs/msg/transform_stamped.hpp>
#include <geometry_msgs/msg/twist.hpp>
#include <nav_msgs/msg/odometry.hpp>
#include <rclcpp/rclcpp.hpp>
#include <sensor_msgs/msg/imu.hpp>
#include <sensor_msgs/msg/laser_scan.hpp>
#include <tf2_ros/transform_broadcaster.h>

#include <cmath>
#include <memory>

// Autonomous Patrol Pilot — publishes raw desired motion onto /cmd_vel_raw (BEFORE IDS Safety Gate).
class DronePatrolNode : public rclcpp::Node {
public:
    DronePatrolNode() : Node("drone_patrol_node") {
        cmd_pub_ = create_publisher<geometry_msgs::msg::Twist>("/cmd_vel_raw", 10);
        timer_ = create_wall_timer(std::chrono::milliseconds(50), [this]() {
            geometry_msgs::msg::Twist twist{};
            twist.linear.x = 0.45;
            twist.angular.z = 0.50;
            cmd_pub_->publish(twist);
        });
    }

private:
    rclcpp::Publisher<geometry_msgs::msg::Twist>::SharedPtr cmd_pub_;
    rclcpp::TimerBase::SharedPtr timer_;
};

// Physics Plant Simulator — subscribes ONLY to the IDS Safety-Gated private
// /cmd_vel_safe topic (no direct /cmd_vel backdoor).
class DroneKinematicsSim : public rclcpp::Node {
public:
    DroneKinematicsSim() : Node("drone_kinematics_sim") {
        odom_pub_ = create_publisher<nav_msgs::msg::Odometry>("/odom", 20);
        imu_pub_ = create_publisher<sensor_msgs::msg::Imu>("/imu", 20);
        scan_pub_ = create_publisher<sensor_msgs::msg::LaserScan>("/scan", 20);
        tf_broadcaster_ = std::make_shared<tf2_ros::TransformBroadcaster>(this);

        cmd_sub_ = create_subscription<geometry_msgs::msg::Twist>(
            "/cmd_vel_safe", 10,
            [this](const geometry_msgs::msg::Twist::SharedPtr msg) {
                target_vx_ = msg->linear.x;
                target_wz_ = msg->angular.z;
            });

        odom_timer_ = create_wall_timer(std::chrono::milliseconds(50), [this]() {
            constexpr double dt = 0.05;
            constexpr double tau = 0.18;
            const double alpha = std::exp(-dt / tau);
            vx_ = (alpha * vx_) + ((1.0 - alpha) * target_vx_);
            wz_ = (alpha * wz_) + ((1.0 - alpha) * target_wz_);

            yaw_ += wz_ * dt;
            pos_x_ += vx_ * std::cos(yaw_) * dt;
            pos_y_ += vx_ * std::sin(yaw_) * dt;

            const auto stamp = now();
            nav_msgs::msg::Odometry odom{};
            odom.header.stamp = stamp;
            odom.header.frame_id = "odom";
            odom.child_frame_id = "base_link";
            odom.pose.pose.position.x = pos_x_;
            odom.pose.pose.position.y = pos_y_;
            odom.pose.pose.position.z = 1.0;
            odom.pose.pose.orientation.z = std::sin(yaw_ / 2.0);
            odom.pose.pose.orientation.w = std::cos(yaw_ / 2.0);
            odom.twist.twist.linear.x = vx_;
            odom.twist.twist.angular.z = wz_;
            odom_pub_->publish(odom);

            sensor_msgs::msg::Imu imu{};
            imu.header.stamp = stamp;
            imu.header.frame_id = "base_link";
            imu.orientation = odom.pose.pose.orientation;
            imu.angular_velocity.z = wz_;
            imu.linear_acceleration.z = 9.81;
            imu_pub_->publish(imu);

            geometry_msgs::msg::TransformStamped t{};
            t.header.stamp = stamp;
            t.header.frame_id = "odom";
            t.child_frame_id = "base_link";
            t.transform.translation.x = pos_x_;
            t.transform.translation.y = pos_y_;
            t.transform.translation.z = 1.0;
            t.transform.rotation = odom.pose.pose.orientation;
            tf_broadcaster_->sendTransform(t);
        });

        scan_timer_ = create_wall_timer(std::chrono::milliseconds(100), [this]() {
            sensor_msgs::msg::LaserScan scan{};
            scan.header.stamp = now();
            scan.header.frame_id = "lidar_link";
            scan.angle_min = 0.0F;
            scan.angle_max = static_cast<float>(2.0 * M_PI);
            scan.angle_increment = static_cast<float>(2.0 * M_PI / 360.0);
            scan.range_min = 0.05F;
            scan.range_max = 12.0F;
            scan.ranges.resize(360, 6.0F);
            scan_pub_->publish(scan);
        });
    }

private:
    rclcpp::Publisher<nav_msgs::msg::Odometry>::SharedPtr odom_pub_;
    rclcpp::Publisher<sensor_msgs::msg::Imu>::SharedPtr imu_pub_;
    rclcpp::Publisher<sensor_msgs::msg::LaserScan>::SharedPtr scan_pub_;
    rclcpp::Subscription<geometry_msgs::msg::Twist>::SharedPtr cmd_sub_;
    std::shared_ptr<tf2_ros::TransformBroadcaster> tf_broadcaster_;
    rclcpp::TimerBase::SharedPtr odom_timer_;
    rclcpp::TimerBase::SharedPtr scan_timer_;

    double pos_x_{0.0}, pos_y_{0.0}, yaw_{0.0};
    double vx_{0.0}, wz_{0.0}, target_vx_{0.0}, target_wz_{0.0};
};

int main(int argc, char** argv) {
    rclcpp::init(argc, argv);
    rclcpp::executors::MultiThreadedExecutor exec;
    auto pilot = std::make_shared<DronePatrolNode>();
    auto plant = std::make_shared<DroneKinematicsSim>();
    exec.add_node(pilot);
    exec.add_node(plant);
    exec.spin();
    rclcpp::shutdown();
    return 0;
}
