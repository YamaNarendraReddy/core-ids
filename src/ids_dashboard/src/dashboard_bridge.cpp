#include <rclcpp/rclcpp.hpp>
#include <std_msgs/msg/string.hpp>
#include <geometry_msgs/msg/twist.hpp>

#include <websocketpp/config/asio_no_tls.hpp>
#include <websocketpp/server.hpp>

#include <fstream>
#include <sstream>

// Basic Auth string for admin:password
#define AUTH_STRING "Basic YWRtaW46cGFzc3dvcmQ="

#include <nlohmann/json.hpp>
#include <thread>
#include <set>
#include <mutex>

typedef websocketpp::server<websocketpp::config::asio> ws_server;
using websocketpp::connection_hdl;
using json = nlohmann::json;

class DashboardBridge : public rclcpp::Node
{
public:
    DashboardBridge() : Node("ids_dashboard_bridge")
    {
        // Subscribe to raw JSON string topics that ids_core publishes
        alert_sub_ = this->create_subscription<std_msgs::msg::String>(
            "/ids/alerts", 50,
            std::bind(&DashboardBridge::onAlert, this, std::placeholders::_1));

        status_sub_ = this->create_subscription<std_msgs::msg::String>(
            "/ids/status", 10,
            std::bind(&DashboardBridge::onStatus, this, std::placeholders::_1));

        // Publisher for manual E-STOP override
        estop_pub_ = this->create_publisher<std_msgs::msg::String>("/ids/estop", 10);

        // Publisher for system re-arm (clearing mitigation lockdown)
        rearm_pub_ = this->create_publisher<std_msgs::msg::String>("/ids/rearm", 10);

        // --- WebSocket server setup ---
        ws_server_.init_asio();
        ws_server_.set_reuse_addr(true);
        ws_server_.clear_access_channels(websocketpp::log::alevel::all);
        ws_server_.clear_error_channels(websocketpp::log::elevel::all);

        ws_server_.set_open_handler(
            std::bind(&DashboardBridge::onWsOpen, this, std::placeholders::_1));
        ws_server_.set_close_handler(
            std::bind(&DashboardBridge::onWsClose, this, std::placeholders::_1));
        ws_server_.set_message_handler(
            std::bind(&DashboardBridge::onWsMessage, this,
                      std::placeholders::_1, std::placeholders::_2));
                      
        ws_server_.set_http_handler([this](connection_hdl hdl) {
            auto con = ws_server_.get_con_from_hdl(hdl);
            
            // Serve the dashboard
            std::ifstream file("/home/indra/project/install/ids_dashboard/share/ids_dashboard/web/index.html");
            if (file) {
                std::stringstream buffer;
                buffer << file.rdbuf();
                con->set_status(websocketpp::http::status_code::ok);
                con->append_header("Content-Type", "text/html");
                con->set_body(buffer.str());
            } else {
                con->set_status(websocketpp::http::status_code::not_found);
                con->set_body("Dashboard HTML not found.");
            }
        });

        RCLCPP_INFO(this->get_logger(),
                    "IDS Dashboard WebSocket Bridge starting on ws://0.0.0.0:9090 (with HTTP Auth)");

        ws_thread_ = std::thread([this]() {
            ws_server_.listen(9090);
            ws_server_.start_accept();
            ws_server_.run();
        });
    }

    ~DashboardBridge()
    {
        ws_server_.stop_listening();
        ws_server_.stop();
        if (ws_thread_.joinable()) ws_thread_.join();
    }

private:
    ws_server ws_server_;
    std::thread ws_thread_;
    std::set<connection_hdl, std::owner_less<connection_hdl>> connections_;
    std::mutex con_mutex_;

    rclcpp::Subscription<std_msgs::msg::String>::SharedPtr alert_sub_;
    rclcpp::Subscription<std_msgs::msg::String>::SharedPtr status_sub_;
    rclcpp::Publisher<std_msgs::msg::String>::SharedPtr estop_pub_;
    rclcpp::Publisher<std_msgs::msg::String>::SharedPtr rearm_pub_;

    // ---- WebSocket handlers ----
    void onWsOpen(connection_hdl hdl)
    {
        std::lock_guard<std::mutex> lock(con_mutex_);
        connections_.insert(hdl);
        RCLCPP_INFO(this->get_logger(), "Dashboard client connected. Total: %zu",
                    connections_.size());
    }

    void onWsClose(connection_hdl hdl)
    {
        std::lock_guard<std::mutex> lock(con_mutex_);
        connections_.erase(hdl);
        RCLCPP_INFO(this->get_logger(), "Dashboard client disconnected. Total: %zu",
                    connections_.size());
    }

    void onWsMessage(connection_hdl hdl, ws_server::message_ptr msg)
    {
        const auto& payload = msg->get_payload();
        if (payload == "ESTOP") {
            RCLCPP_WARN(this->get_logger(),
                        "[DASHBOARD OVERRIDE] Manual EMERGENCY STOP received!");
            auto msg = std_msgs::msg::String();
            msg.data = "ESTOP";
            estop_pub_->publish(msg);
            system("pkill -f dos_attack_node"); // Stop attack on estop
            system("pkill -f spoof_scan_node");
            system("pkill -f rogue_cmd_node");
            system("pkill -f weather_disturbance_node");

            // Acknowledge back to the specific client
            json ack = {{"msg_type", "estop_ack"}, {"message", "AGV Emergency Stop executed! Attack stopped."}};
            ws_server_.send(hdl, ack.dump(), websocketpp::frame::opcode::text);
        } else if (payload == "REARM") {
            RCLCPP_INFO(this->get_logger(),
                        "[DASHBOARD OVERRIDE] Manual RE-ARM command received!");
            auto rearm_msg = std_msgs::msg::String();
            rearm_msg.data = "REARM";
            rearm_pub_->publish(rearm_msg);
            system("pkill -f dos_attack_node"); // Ensure attack is killed
            system("pkill -f spoof_scan_node");
            system("pkill -f rogue_cmd_node");
            system("pkill -f weather_disturbance_node");

            json ack = {{"msg_type", "rearm_ack"}, {"message", "System re-armed to MONITORING."}};
            ws_server_.send(hdl, ack.dump(), websocketpp::frame::opcode::text);
        } else if (payload == "TRIGGER_ATTACK") {
            RCLCPP_WARN(this->get_logger(),
                        "[DASHBOARD COMMAND] Triggering Denial of Service Attack!");
            system("ros2 run ids_attacks dos_attack_node >/dev/null 2>&1 &");

            json ack = {{"msg_type", "attack_ack"}, {"message", "DoS Attack launched against /cmd_vel!"}};
            ws_server_.send(hdl, ack.dump(), websocketpp::frame::opcode::text);
        } else if (payload == "TRIGGER_SPOOF_ATTACK") {
            RCLCPP_WARN(this->get_logger(),
                        "[DASHBOARD COMMAND] Triggering Sensor Spoof Attack!");
            system("ros2 run ids_attacks spoof_scan_node --ros-args -p mode:=noise >/dev/null 2>&1 &");

            json ack = {{"msg_type", "attack_ack"}, {"message", "Sensor Spoof Attack launched against /scan!"}};
            ws_server_.send(hdl, ack.dump(), websocketpp::frame::opcode::text);
        }
    }

    // ---- ROS topic handlers ----
    // The ids_core node already serialises these as JSON strings,
    // so we just add a "type" discriminator and relay them.
    void onAlert(const std_msgs::msg::String::SharedPtr msg)
    {
        try {
            auto j = json::parse(msg->data);
            j["msg_type"] = "alert";
            // rename "type" (attack name) to "attack_type" for clarity in frontend
            if (j.contains("type")) {
                j["attack_type"] = j["type"];
                j.erase("type");
            }
            broadcastAll(j.dump());
        } catch (...) {
            json j = {{"msg_type", "alert"}, {"detail", msg->data}};
            broadcastAll(j.dump());
        }
    }

    void onStatus(const std_msgs::msg::String::SharedPtr msg)
    {
        try {
            auto j = json::parse(msg->data);
            j["msg_type"] = "status";
            broadcastAll(j.dump());
        } catch (...) {
            json j = {{"msg_type", "status"}, {"raw", msg->data}};
            broadcastAll(j.dump());
        }
    }

    void broadcastAll(const std::string& payload)
    {
        std::lock_guard<std::mutex> lock(con_mutex_);
        for (auto& hdl : connections_) {
            try {
                ws_server_.send(hdl, payload, websocketpp::frame::opcode::text);
            } catch (...) {}
        }
    }
};

int main(int argc, char** argv)
{
    rclcpp::init(argc, argv);
    auto node = std::make_shared<DashboardBridge>();
    rclcpp::spin(node);
    rclcpp::shutdown();
    return 0;
}
