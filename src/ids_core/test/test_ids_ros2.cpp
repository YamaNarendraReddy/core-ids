#include "ids_core/ids_lifecycle_node.hpp"

#include <gtest/gtest.h>
#include <lifecycle_msgs/msg/state.hpp>

#include <chrono>
#include <cstdio>
#include <thread>

using namespace std::chrono_literals;

class IdsRos2TestFixture : public ::testing::Test {
protected:
    static void SetUpTestSuite() {
        if (!rclcpp::ok()) {
            rclcpp::init(0, nullptr);
        }
    }
};

TEST_F(IdsRos2TestFixture, LifecycleSafetyGateAndAuthorizedRearm) {
    const std::string audit_path = "/tmp/test_ros2_ids_audit.log";
    std::remove(audit_path.c_str());

    rclcpp::NodeOptions opts;
    opts.parameter_overrides({
        {"audit_log_path", audit_path},
        {"enforce_publisher_policy", false},
        {"auth_token", "TEST-TOKEN"},
        {"edge_udp_rx_port", 18999}
    });
    auto ids_node = std::make_shared<ids_ros2::IDSCoreLifecycleNode>(opts);
    ASSERT_EQ(ids_node->configure().id(), lifecycle_msgs::msg::State::PRIMARY_STATE_INACTIVE);
    ASSERT_EQ(ids_node->activate().id(), lifecycle_msgs::msg::State::PRIMARY_STATE_ACTIVE);
    ASSERT_TRUE(ids_node->sto_allowed());

    auto tester = std::make_shared<rclcpp::Node>("test_harness_node");
    geometry_msgs::msg::Twist last_safe{};
    int safe_count = 0;
    auto safe_sub = tester->create_subscription<geometry_msgs::msg::Twist>(
        "/cmd_vel", 10,
        [&](const geometry_msgs::msg::Twist::SharedPtr msg) {
            last_safe = *msg;
            ++safe_count;
        });
    auto raw_pub = tester->create_publisher<geometry_msgs::msg::Twist>("/cmd_vel_raw", 10);
    auto srv_client = tester->create_client<ids_msgs::srv::SafetyCommand>("/ids/safety_command");

    rclcpp::executors::SingleThreadedExecutor exec;
    exec.add_node(ids_node->get_node_base_interface());
    exec.add_node(tester);

    auto spin_ms = [&](int ms) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (std::chrono::steady_clock::now() < deadline) {
            exec.spin_some();
            std::this_thread::sleep_for(5ms);
        }
    };

    // 1. Valid command passes through SafetyGate
    geometry_msgs::msg::Twist cmd{};
    cmd.linear.x = 0.5;
    raw_pub->publish(cmd);
    spin_ms(120);
    ASSERT_GT(safe_count, 0);
    EXPECT_NEAR(last_safe.linear.x, 0.5, 1e-3);
    EXPECT_EQ(ids_node->ids_state(), ids::IdsState::kMonitoring);

    // 2. Overspeed hijack -> triggers SAFE_STOP, cuts STO & drops /cmd_vel linear.x to 0.0
    cmd.linear.x = 4.5;
    raw_pub->publish(cmd);
    spin_ms(120);
    EXPECT_EQ(ids_node->ids_state(), ids::IdsState::kSafeStop);
    EXPECT_FALSE(ids_node->sto_allowed());
    EXPECT_NEAR(last_safe.linear.x, 0.0, 1e-3);

    // 3. Unauthorized REARM token MUST be rejected
    ASSERT_TRUE(srv_client->wait_for_service(1s));
    auto bad_req = std::make_shared<ids_msgs::srv::SafetyCommand::Request>();
    bad_req->action = "REARM";
    bad_req->auth_token = "WRONG";
    auto fut1 = srv_client->async_send_request(bad_req);
    ASSERT_EQ(exec.spin_until_future_complete(fut1, 2s), rclcpp::FutureReturnCode::SUCCESS);
    EXPECT_FALSE(fut1.get()->accepted);
    EXPECT_EQ(ids_node->ids_state(), ids::IdsState::kSafeStop);

    // 4. Valid REARM token restores MONITORING & STO
    auto good_req = std::make_shared<ids_msgs::srv::SafetyCommand::Request>();
    good_req->action = "REARM";
    good_req->auth_token = "TEST-TOKEN";
    auto fut2 = srv_client->async_send_request(good_req);
    ASSERT_EQ(exec.spin_until_future_complete(fut2, 2s), rclcpp::FutureReturnCode::SUCCESS);
    EXPECT_TRUE(fut2.get()->accepted);
    EXPECT_EQ(ids_node->ids_state(), ids::IdsState::kMonitoring);
    EXPECT_TRUE(ids_node->sto_allowed());

    ASSERT_EQ(ids_node->deactivate().id(), lifecycle_msgs::msg::State::PRIMARY_STATE_INACTIVE);
    ASSERT_EQ(ids_node->cleanup().id(), lifecycle_msgs::msg::State::PRIMARY_STATE_UNCONFIGURED);
    std::remove(audit_path.c_str());
}

TEST_F(IdsRos2TestFixture, GraphPolicyDetectsRoguePublisher) {
    const std::string audit_path = "/tmp/test_ros2_ids_policy.log";
    std::remove(audit_path.c_str());

    rclcpp::NodeOptions opts;
    opts.parameter_overrides({
        {"audit_log_path", audit_path},
        {"enforce_publisher_policy", true},
        {"allowed_cmd_publishers", "drone_patrol_node"},
        {"edge_udp_rx_port", 19000}
    });
    auto ids_node = std::make_shared<ids_ros2::IDSCoreLifecycleNode>(opts);
    ASSERT_EQ(ids_node->configure().id(), lifecycle_msgs::msg::State::PRIMARY_STATE_INACTIVE);
    ASSERT_EQ(ids_node->activate().id(), lifecycle_msgs::msg::State::PRIMARY_STATE_ACTIVE);

    auto rogue_node = std::make_shared<rclcpp::Node>("rogue_untrusted_injector");
    auto rogue_pub = rogue_node->create_publisher<geometry_msgs::msg::Twist>("/cmd_vel_raw", 10);
    (void)rogue_pub;

    rclcpp::executors::SingleThreadedExecutor exec;
    exec.add_node(ids_node->get_node_base_interface());
    exec.add_node(rogue_node);

    const auto deadline = std::chrono::steady_clock::now() + 1200ms;
    while (std::chrono::steady_clock::now() < deadline &&
           ids_node->ids_state() != ids::IdsState::kSafeStop) {
        exec.spin_some();
        std::this_thread::sleep_for(20ms);
    }

    EXPECT_EQ(ids_node->ids_state(), ids::IdsState::kSafeStop);
    EXPECT_FALSE(ids_node->sto_allowed());

    ASSERT_EQ(ids_node->deactivate().id(), lifecycle_msgs::msg::State::PRIMARY_STATE_INACTIVE);
    ASSERT_EQ(ids_node->cleanup().id(), lifecycle_msgs::msg::State::PRIMARY_STATE_UNCONFIGURED);
    std::remove(audit_path.c_str());
}
