// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_edge/linux_net_monitor.hpp"
#include "ids_edge/transports.hpp"
#include "ids_embedded/can_guard.hpp"
#include "ids_embedded/ids_engine.hpp"
#include "ids_msgs/msg/can_frame_alert.hpp"
#include "ids_msgs/msg/detection_event.hpp"

#include <diagnostic_msgs/msg/diagnostic_array.hpp>
#include <rclcpp/rclcpp.hpp>

#include <chrono>

using namespace std::chrono_literals;

class NetworkMonitorNode : public rclcpp::Node {
public:
    NetworkMonitorNode() : Node("network_monitor_node") {
        declare_parameter("syn_recv_limit", 32);
        declare_parameter<int64_t>("rx_bps_limit", int64_t{52428800});
        declare_parameter("can_interface", std::string(""));
        declare_parameter("can_max_rate_hz", 500);
        declare_parameter("can_rules_csv", std::string(""));

        const int syn_lim = static_cast<int>(get_parameter("syn_recv_limit").as_int());
        const int64_t rx_lim = get_parameter("rx_bps_limit").as_int();
        net_mon_.set_thresholds(static_cast<uint32_t>(std::max(1, syn_lim)),
                                static_cast<uint64_t>(std::max<int64_t>(1024, rx_lim)));

        ids::IdsConfig cfg{};
        cfg.can_max_rate_hz = static_cast<uint32_t>(std::max(10L, get_parameter("can_max_rate_hz").as_int()));
        can_engine_.configure(cfg);
        can_engine_.arm(now_us());
        ids::load_default_can_rules(can_engine_.can_guard());
        const auto can_rules_csv = get_parameter("can_rules_csv").as_string();
        if (!can_rules_csv.empty()) {
            (void)ids::load_can_rules_csv(can_rules_csv.c_str(), can_engine_.can_guard());
        }

        const auto can_iface = get_parameter("can_interface").as_string();
        if (!can_iface.empty()) {
            if (transports_.open_can(can_iface)) {
                RCLCPP_INFO(get_logger(), "Tier 0 SocketCAN monitor attached to '%s'", can_iface.c_str());
            } else {
                RCLCPP_WARN(get_logger(), "SocketCAN interface '%s' unavailable", can_iface.c_str());
            }
        }

        event_pub_ = create_publisher<ids_msgs::msg::DetectionEvent>("/ids/events", 20);
        can_pub_ = create_publisher<ids_msgs::msg::CanFrameAlert>("/ids/can_alerts", 20);
        diag_pub_ = create_publisher<diagnostic_msgs::msg::DiagnosticArray>("/diagnostics", 10);

        fast_can_timer_ = create_wall_timer(20ms, [this]() {
            if (!transports_.can_open()) {
                return;
            }
            const uint64_t t = now_us();
            transports_.poll_all(can_engine_, t);
            can_engine_.tick(t);
            ids::DetectionEvent ev{};
            while (can_engine_.pop_event(ev)) {
                emit_event(ev);
                ids_msgs::msg::CanFrameAlert cal{};
                cal.stamp = now();
                cal.can_id = static_cast<uint32_t>(ev.metric_value);
                cal.dlc = 8U;
                cal.reason = ev.detail.data();
                can_pub_->publish(cal);
            }
        });

        net_timer_ = create_wall_timer(1000ms, [this]() {
            const uint64_t t = now_us();
            ids_edge::NetHealthSnapshot snap{};
            ids::DetectionEvent ev{};
            bool triggered = false;
            (void)net_mon_.sample_and_evaluate(t, snap, ev, triggered);
            if (triggered) {
                emit_event(ev);
            }

            diagnostic_msgs::msg::DiagnosticArray arr{};
            arr.header.stamp = now();
            diagnostic_msgs::msg::DiagnosticStatus ds{};
            ds.name = "ids_network: Tier 0 Host & Bus Monitor";
            ds.level = triggered ? diagnostic_msgs::msg::DiagnosticStatus::WARN
                                 : diagnostic_msgs::msg::DiagnosticStatus::OK;
            ds.message = "SYN_RECV=" + std::to_string(snap.tcp_syn_recv) +
                         " RX_BPS=" + std::to_string(snap.rx_bytes_per_sec);
            arr.status.push_back(ds);
            diag_pub_->publish(arr);
        });

        RCLCPP_INFO(get_logger(), "Tier 0 Network & SocketCAN IDS ready (zero external ML dependencies)");
    }

private:
    static uint64_t now_us() noexcept {
        return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count());
    }

    void emit_event(const ids::DetectionEvent& ev) {
        ids_msgs::msg::DetectionEvent msg{};
        msg.stamp = now();
        msg.attack_type = ids::to_string(ev.attack_type);
        msg.tier = static_cast<uint8_t>(ev.tier);
        msg.severity = static_cast<uint8_t>(ev.severity);
        msg.confidence = ev.confidence;
        msg.source_topic = ev.source.data();
        msg.target_platform = "LINUX_EDGE";
        msg.metric_value = ev.metric_value;
        msg.threshold = ev.threshold;
        msg.detail = ev.detail.data();
        event_pub_->publish(msg);
        RCLCPP_ERROR(get_logger(), "[ALERT T0] %s | %s", msg.attack_type.c_str(), msg.detail.c_str());
    }

    ids_edge::LinuxNetMonitor net_mon_;
    ids_edge::EdgeTransports transports_;
    ids::IdsEngine can_engine_;

    rclcpp::Publisher<ids_msgs::msg::DetectionEvent>::SharedPtr event_pub_;
    rclcpp::Publisher<ids_msgs::msg::CanFrameAlert>::SharedPtr can_pub_;
    rclcpp::Publisher<diagnostic_msgs::msg::DiagnosticArray>::SharedPtr diag_pub_;
    rclcpp::TimerBase::SharedPtr fast_can_timer_;
    rclcpp::TimerBase::SharedPtr net_timer_;
};

int main(int argc, char** argv) {
    rclcpp::init(argc, argv);
    rclcpp::spin(std::make_shared<NetworkMonitorNode>());
    rclcpp::shutdown();
    return 0;
}
