#include <rclcpp/rclcpp.hpp>
#include <geometry_msgs/msg/twist.hpp>
#include <nav_msgs/msg/odometry.hpp>
#include <std_msgs/msg/string.hpp>
#include <cmath>
#include <tf2_ros/transform_broadcaster.h>
#include <geometry_msgs/msg/transform_stamped.hpp>

// This node ONLY acts as the autonomous patrol pilot.
// It sends cmd_vel commands. It DOES NOT estimate odometry.
class DronePatrolNode : public rclcpp::Node {
public:
    DronePatrolNode() : Node("drone_patrol_node") {
        cmd_pub_ = this->create_publisher<geometry_msgs::msg::Twist>("/cmd_vel", 10);
        
        sub_ = this->create_subscription<std_msgs::msg::String>("/ids/status", 10,
            [this](std_msgs::msg::String::SharedPtr msg) {
                if (msg->data.find("MITIGATING") != std::string::npos) {
                    active_ = false;
                } else if (msg->data.find("MONITORING") != std::string::npos) {
                    active_ = true;
                }
            });

        cmd_timer_ = this->create_wall_timer(std::chrono::milliseconds(100),
            [this]() {
                if (!active_) {
                    auto twist = geometry_msgs::msg::Twist();
                    twist.linear.x = 0.0;
                    twist.angular.z = 0.0;
                    cmd_pub_->publish(twist);
                    return;
                }
                
                auto twist = geometry_msgs::msg::Twist();
                twist.linear.x = 0.4; // Slower forward speed
                twist.linear.y = 0.0;
                twist.linear.z = 0.0; 
                
                // Tight circle trajectory
                twist.angular.z = 0.5;
                
                cmd_pub_->publish(twist);
            });
    }
private:
    rclcpp::Publisher<geometry_msgs::msg::Twist>::SharedPtr cmd_pub_;
    rclcpp::Subscription<std_msgs::msg::String>::SharedPtr sub_;
    rclcpp::TimerBase::SharedPtr cmd_timer_;
    bool active_ = true;
};

#include <sensor_msgs/msg/laser_scan.hpp>

// This node acts as the PHYSICS SIMULATOR.
// It listens to /cmd_vel and perfectly integrates it into /odom and TF.
class DroneKinematicsSim : public rclcpp::Node {
public:
    DroneKinematicsSim() : Node("drone_kinematics_sim") {
        odom_pub_ = this->create_publisher<nav_msgs::msg::Odometry>("/odom", 20);
        scan_pub_ = this->create_publisher<sensor_msgs::msg::LaserScan>("/scan", 20);
        tf_broadcaster_ = std::make_shared<tf2_ros::TransformBroadcaster>(this);
        
        status_sub_ = this->create_subscription<std_msgs::msg::String>("/ids/status", 10,
            [this](std_msgs::msg::String::SharedPtr msg) {
                if (msg->data.find("MITIGATING") != std::string::npos) {
                    is_mitigating_ = true;
                } else if (msg->data.find("MONITORING") != std::string::npos) {
                    is_mitigating_ = false;
                }
            });

        rearm_sub_ = this->create_subscription<std_msgs::msg::String>("/ids/rearm", 10,
            [this](std_msgs::msg::String::SharedPtr /*msg*/) {
                // Reset drone position on re-arm!
                pos_x_ = 0.0;
                pos_y_ = 0.0;
                yaw_ = 0.0;
                is_mitigating_ = false;
            });

        estop_sub_ = this->create_subscription<std_msgs::msg::String>("/ids/estop", 10,
            [this](std_msgs::msg::String::SharedPtr /*msg*/) {
                // Freeze instantly!
                is_mitigating_ = true;
                current_linear_x_ = 0.0;
                current_angular_z_ = 0.0;
            });

        // Listen to actual cmd_vel, which might be attacked!
        cmd_sub_ = this->create_subscription<geometry_msgs::msg::Twist>("/cmd_vel", 10,
            [this](geometry_msgs::msg::Twist::SharedPtr msg) {
                if (!is_mitigating_) {
                    current_linear_x_ = msg->linear.x;
                    current_angular_z_ = msg->angular.z;
                } else {
                    current_linear_x_ = 0.0;
                    current_angular_z_ = 0.0;
                }
            });

        odom_timer_ = this->create_wall_timer(std::chrono::milliseconds(50),
            [this]() {
                double dt = 0.05;
                
                // Integrate based on what we ACTUALLY received on /cmd_vel
                yaw_ += current_angular_z_ * dt;
                pos_x_ += current_linear_x_ * std::cos(yaw_) * dt;
                pos_y_ += current_linear_x_ * std::sin(yaw_) * dt;

                auto stamp = this->now();
                auto odom = nav_msgs::msg::Odometry();
                odom.header.stamp = stamp;
                odom.header.frame_id = "odom";
                odom.child_frame_id = "base_link";

                odom.pose.pose.position.x = pos_x_;
                odom.pose.pose.position.y = pos_y_;
                odom.pose.pose.position.z = 1.0; 

                odom.pose.pose.orientation.z = std::sin(yaw_ / 2.0);
                odom.pose.pose.orientation.w = std::cos(yaw_ / 2.0);

                odom.twist.twist.linear.x = current_linear_x_;
                odom.twist.twist.angular.z = current_angular_z_;

                odom_pub_->publish(odom);

                geometry_msgs::msg::TransformStamped t;
                t.header.stamp = stamp;
                t.header.frame_id = "odom";
                t.child_frame_id = "base_link";
                t.transform.translation.x = pos_x_;
                t.transform.translation.y = pos_y_;
                t.transform.translation.z = 1.0;
                t.transform.rotation.x = 0.0;
                t.transform.rotation.y = 0.0;
                t.transform.rotation.z = std::sin(yaw_ / 2.0);
                t.transform.rotation.w = std::cos(yaw_ / 2.0);
                tf_broadcaster_->sendTransform(t);
            });

        // Publish a clean 10Hz LiDAR scan so the user can see it in RViz
        scan_timer_ = this->create_wall_timer(std::chrono::milliseconds(100),
            [this]() {
                auto msg = sensor_msgs::msg::LaserScan();
                msg.header.stamp = this->now();
                msg.header.frame_id = "lidar_link";
                msg.angle_min = 0.0;
                msg.angle_max = 2.0 * M_PI;
                msg.angle_increment = (2.0 * M_PI) / 640.0;
                msg.range_min = 0.05f;
                msg.range_max = 12.0f;
                msg.ranges.resize(640, 6.0f); // A clean 6-meter circle
                scan_pub_->publish(msg);
            });
    }
private:
    rclcpp::Publisher<nav_msgs::msg::Odometry>::SharedPtr odom_pub_;
    rclcpp::Publisher<sensor_msgs::msg::LaserScan>::SharedPtr scan_pub_;
    rclcpp::Subscription<geometry_msgs::msg::Twist>::SharedPtr cmd_sub_;
    rclcpp::Subscription<std_msgs::msg::String>::SharedPtr status_sub_;
    rclcpp::Subscription<std_msgs::msg::String>::SharedPtr rearm_sub_;
    rclcpp::Subscription<std_msgs::msg::String>::SharedPtr estop_sub_;
    std::shared_ptr<tf2_ros::TransformBroadcaster> tf_broadcaster_;
    rclcpp::TimerBase::SharedPtr odom_timer_;
    rclcpp::TimerBase::SharedPtr scan_timer_;

    double pos_x_ = 0.0;
    double pos_y_ = 0.0;
    double yaw_ = 0.0;
    double current_linear_x_ = 0.0;
    double current_angular_z_ = 0.0;
    bool is_mitigating_ = false;
};

int main(int argc, char** argv) {
    rclcpp::init(argc, argv);
    
    rclcpp::executors::MultiThreadedExecutor executor;
    
    auto patrol_node = std::make_shared<DronePatrolNode>();
    auto sim_node = std::make_shared<DroneKinematicsSim>();
    
    executor.add_node(patrol_node);
    executor.add_node(sim_node);
    
    executor.spin();
    rclcpp::shutdown();
    return 0;
}
