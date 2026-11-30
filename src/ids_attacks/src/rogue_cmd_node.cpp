// =============================================================================
// rogue_cmd_node.cpp — Rogue node that sporadically hijacks navigation
//                       by publishing unauthorized velocity commands
// =============================================================================

#include <rclcpp/rclcpp.hpp>
#include <geometry_msgs/msg/twist.hpp>
#include <chrono>
#include <random>

using namespace std::chrono_literals;

class RogueCmdNode : public rclcpp::Node
{
public:
    RogueCmdNode() : Node("rogue_cmd_node"), gen_(std::random_device{}())
    {
        declare_parameter("duration_sec", 15.0);
        declare_parameter("inject_interval_ms", 500);  // Time between injections
        declare_parameter("burst_count", 3);            // Messages per burst

        duration_       = get_parameter("duration_sec").as_double();
        burst_count_    = get_parameter("burst_count").as_int();
        int interval_ms = get_parameter("inject_interval_ms").as_int();

        pub_ = create_publisher<geometry_msgs::msg::Twist>("/cmd_vel", 10);

        timer_ = create_wall_timer(
            std::chrono::milliseconds(interval_ms),
            std::bind(&RogueCmdNode::inject, this));

        start_time_ = std::chrono::steady_clock::now();

        RCLCPP_WARN(get_logger(),
            "=== ROGUE NODE STARTED === Injecting commands every %d ms",
            interval_ms);
    }

private:
    void inject()
    {
        auto elapsed = std::chrono::duration<double>(
            std::chrono::steady_clock::now() - start_time_).count();

        if (elapsed > duration_) {
            RCLCPP_WARN(get_logger(),
                "=== ROGUE NODE STOPPED === Injected %zu commands", count_);
            timer_->cancel();
            rclcpp::shutdown();
            return;
        }

        // Inject a short burst of hard-turn commands
        // This simulates an attacker trying to drive the robot off course
        // Exceeds the max bounds of (1.0 linear, 2.5 angular) to trigger Tier 1 Rogue Kinematics
        std::uniform_real_distribution<double> linear_dist(-2.0, 3.0);
        std::uniform_real_distribution<double> angular_dist(-4.0, 4.0);

        for (int i = 0; i < burst_count_; ++i) {
            auto msg = geometry_msgs::msg::Twist();
            msg.linear.x  = linear_dist(gen_);
            msg.angular.z = angular_dist(gen_);  // Random aggressive turn
            pub_->publish(msg);
            count_++;
        }
    }

    rclcpp::Publisher<geometry_msgs::msg::Twist>::SharedPtr pub_;
    rclcpp::TimerBase::SharedPtr timer_;
    std::chrono::steady_clock::time_point start_time_;
    double duration_;
    int burst_count_;
    size_t count_ = 0;
    std::mt19937 gen_;
};

int main(int argc, char* argv[])
{
    rclcpp::init(argc, argv);
    rclcpp::spin(std::make_shared<RogueCmdNode>());
    rclcpp::shutdown();
    return 0;
}
