#include <rclcpp/rclcpp.hpp>
#include <geometry_msgs/msg/twist.hpp>
#include <chrono>
#include <random>

using namespace std::chrono_literals;

class WeatherDisturbanceNode : public rclcpp::Node
{
public:
    WeatherDisturbanceNode() : Node("weather_disturbance_node"), gen_(std::random_device{}())
    {
        pub_ = create_publisher<geometry_msgs::msg::Twist>("/cmd_vel", 10);
        start_time_ = std::chrono::steady_clock::now();
        RCLCPP_WARN(get_logger(), "=== EXTREME WEATHER: HURRICANE GUSTS INJECTED ===");
        
        // Start the turbulent wind cycle
        schedule_next_gust();
    }
private:
    void schedule_next_gust() {
        // Highly irregular timing simulates physical turbulence/jitter
        // This spikes the inter-arrival time (IAT) variance in the IDS
        // Average ~20ms (50 Hz) creates enough statistical drift to breach
        // the 9.21 Mahalanobis threshold, but avoids the 100Hz DoS hard cutoff.
        std::uniform_int_distribution<int> time_dist(10, 30);
        int next_ms = time_dist(gen_);
        
        timer_ = create_wall_timer(std::chrono::milliseconds(next_ms),
            std::bind(&WeatherDisturbanceNode::inject_wind, this));
    }

    void inject_wind()
    {
        timer_->cancel(); // Cancel current timer to reschedule

        auto elapsed = std::chrono::duration<double>(
            std::chrono::steady_clock::now() - start_time_).count();
        if (elapsed > 10.0) {
            rclcpp::shutdown();
            return;
        }

        // Small drift that doesn't immediately trip the hard Semantic (0.3m/s) threshold,
        // but creates enough f_vel_z anomaly to combine with the timing anomaly
        std::uniform_real_distribution<double> noise(-0.15, 0.15);
        auto msg = geometry_msgs::msg::Twist();
        
        // Add turbulent drift to the existing forward motion (patrol node sends 0.4)
        msg.linear.x = 0.4 + noise(gen_); 
        msg.linear.y = noise(gen_); 
        msg.linear.z = noise(gen_); 
        
        pub_->publish(msg);
        
        schedule_next_gust(); // Reschedule recursively
    }
    rclcpp::Publisher<geometry_msgs::msg::Twist>::SharedPtr pub_;
    rclcpp::TimerBase::SharedPtr timer_;
    std::chrono::steady_clock::time_point start_time_;
    std::mt19937 gen_;
};

int main(int argc, char* argv[])
{
    rclcpp::init(argc, argv);
    rclcpp::spin(std::make_shared<WeatherDisturbanceNode>());
    rclcpp::shutdown();
    return 0;
}
