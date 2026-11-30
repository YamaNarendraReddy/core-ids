#include <webots_ros2_driver/PluginInterface.hpp>
#include <webots_ros2_driver/WebotsNode.hpp>
#include <webots/supervisor.h>
#include <webots/robot.h>
#include <geometry_msgs/msg/twist.hpp>
#include <rclcpp/rclcpp.hpp>

namespace ids_bringup {

class DroneVisualPlugin : public webots_ros2_driver::PluginInterface {
private:
    WbNodeRef robot_node_;
    WbFieldRef trans_field_;
    WbFieldRef rot_field_;
    rclcpp::Subscription<geometry_msgs::msg::Twist>::SharedPtr sub_;
    
    double vx_ = 0.0;
    double wz_ = 0.0;
    double yaw_ = 0.0;
    double x_ = 0.0;
    double y_ = 0.0;

public:
    void init(webots_ros2_driver::WebotsNode *node, std::unordered_map<std::string, std::string> &/*parameters*/) override {
        robot_node_ = wb_supervisor_node_get_self();
        if (!robot_node_) {
            RCLCPP_ERROR(node->get_logger(), "DroneVisualPlugin requires supervisor TRUE in the Webots node!");
            return;
        }

        trans_field_ = wb_supervisor_node_get_field(robot_node_, "translation");
        rot_field_ = wb_supervisor_node_get_field(robot_node_, "rotation");

        if(trans_field_) {
            const double* t = wb_supervisor_field_get_sf_vec3f(trans_field_);
            x_ = t[0];
            y_ = t[1];
        }
        if(rot_field_) {
            const double* r = wb_supervisor_field_get_sf_rotation(rot_field_);
            yaw_ = r[3]; 
        }
        
        sub_ = node->create_subscription<geometry_msgs::msg::Twist>("/cmd_vel", 10,
            [this](geometry_msgs::msg::Twist::SharedPtr msg) {
                vx_ = msg->linear.x;
                wz_ = msg->angular.z;
            });
            
        RCLCPP_INFO(node->get_logger(), "DroneVisualPlugin (C) initialized successfully. Anti-Gravity kinematics engaged.");
    }

    void step() override {
        if (!robot_node_ || !trans_field_ || !rot_field_) return;

        double dt = wb_robot_get_basic_time_step() / 1000.0;

        yaw_ += wz_ * dt;
        x_ += vx_ * std::cos(yaw_) * dt;
        y_ += vx_ * std::sin(yaw_) * dt;

        double trans[3] = {x_, y_, 1.5}; 
        wb_supervisor_field_set_sf_vec3f(trans_field_, trans);

        double rot[4] = {0.0, 0.0, 1.0, yaw_};
        wb_supervisor_field_set_sf_rotation(rot_field_, rot);
    }
};

} // namespace ids_bringup

#include "pluginlib/class_list_macros.hpp"
PLUGINLIB_EXPORT_CLASS(ids_bringup::DroneVisualPlugin, webots_ros2_driver::PluginInterface)
