#include "ids_edge/linux_net_monitor.hpp"
#include "ids_edge/persistent_audit.hpp"
#include "ids_edge/transports.hpp"
#include "ids_embedded/ids_engine.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>

namespace {

std::atomic<bool> g_running{true};

void handle_signal(int /*sig*/) { g_running.store(false); }

uint64_t steady_now_us() noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

void print_usage(const char* prog) {
    std::printf(
        "Usage: %s [options]\n"
        "  --uart <dev>         Serial device for ESP32 link (e.g. /dev/ttyUSB0)\n"
        "  --baud <rate>        Serial baud rate (default 115200)\n"
        "  --can <iface>        SocketCAN interface (e.g. can0, vcan0)\n"
        "  --udp-rx <port>      UDP listen port (default 8889)\n"
        "  --udp-tx <ip:port>   UDP target for signed frames (default 127.0.0.1:8888)\n"
        "  --ipc-sock <path>    Unix socket for local telemetry stream (default /tmp/ids_edge.sock)\n"
        "  --audit <path>       Keyed HMAC audit ledger path (default ids_edge_audit.log)\n"
        "  --bridge-udp-uart    Forward authenticated UDP control <-> UART telemetry verbatim\n"
        "  --uav                Use UAV 6-DOF kinematic profile\n"
        "  --once               Run single self-check tick and exit\n",
        prog);
}

} // namespace

int main(int argc, char** argv) {
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    std::string uart_dev;
    int baud = 115200;
    std::string can_iface;
    uint16_t udp_rx_port = 8889U;
    std::string udp_tx_ip = "127.0.0.1";
    uint16_t udp_tx_port = 8888U;
    std::string ipc_sock = "/tmp/ids_edge.sock";
    std::string audit_path = "ids_edge_audit.log";
    bool bridge_udp_uart = false;
    bool is_uav = false;
    bool once = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--uart" && i + 1 < argc) {
            uart_dev = argv[++i];
        } else if (arg == "--baud" && i + 1 < argc) {
            baud = std::stoi(argv[++i]);
        } else if (arg == "--can" && i + 1 < argc) {
            can_iface = argv[++i];
        } else if (arg == "--udp-rx" && i + 1 < argc) {
            udp_rx_port = static_cast<uint16_t>(std::stoul(argv[++i]));
        } else if (arg == "--udp-tx" && i + 1 < argc) {
            const std::string val = argv[++i];
            const auto pos = val.find(':');
            if (pos != std::string::npos) {
                udp_tx_ip = val.substr(0, pos);
                udp_tx_port = static_cast<uint16_t>(std::stoul(val.substr(pos + 1)));
            }
        } else if (arg == "--ipc-sock" && i + 1 < argc) {
            ipc_sock = argv[++i];
        } else if (arg == "--audit" && i + 1 < argc) {
            audit_path = argv[++i];
        } else if (arg == "--bridge-udp-uart") {
            bridge_udp_uart = true;
        } else if (arg == "--uav") {
            is_uav = true;
        } else if (arg == "--once") {
            once = true;
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        }
    }

    ids::IdsConfig cfg{};
    cfg.platform = is_uav ? ids::PlatformKind::kUav : ids::PlatformKind::kGroundAgv;
    cfg.require_heartbeat = false;

    ids::IdsEngine engine(cfg, 1U);
    (void)engine.can_guard().add_rule(ids::CanRule{0x101U, 8U, false, 5000U, 0U});
    (void)engine.can_guard().add_rule(ids::CanRule{0x201U, 8U, false, 5000U, 0U});
    (void)engine.can_guard().add_rule(ids::CanRule{0x301U, 8U, false, 2000U, 0U});
    (void)engine.can_guard().add_rule(ids::CanRule{0x180U, 8U, false, 0U, 0U});

    ids_edge::PersistentAuditLog audit_file(audit_path, cfg.hmac_key);
    uint32_t boot_epoch = 1U;
    if (!audit_file.open_and_seed(engine.audit_ledger(), boot_epoch)) {
        std::fprintf(stderr, "[ERROR] Audit log integrity compromised or unwritable: %s\n", audit_path.c_str());
        return 1;
    }

    ids_edge::EdgeTransports transports;
    if (!uart_dev.empty() && !transports.open_uart(uart_dev, baud)) {
        std::fprintf(stderr, "[WARN] UART unavailable on %s — continuing without serial\n", uart_dev.c_str());
    }
    if (!can_iface.empty() && !transports.open_can(can_iface)) {
        std::fprintf(stderr, "[WARN] SocketCAN unavailable on %s — continuing without CAN\n", can_iface.c_str());
    }
    if (!transports.open_udp(udp_rx_port, udp_tx_ip, udp_tx_port)) {
        std::fprintf(stderr, "[WARN] UDP bind failed on :%u\n", udp_rx_port);
    }
    (void)transports.open_unix_ipc(ipc_sock);
    transports.set_relay_mode(bridge_udp_uart);

    ids_edge::LinuxNetMonitor net_mon;
    const uint64_t start_us = steady_now_us();
    engine.arm(start_us);

    std::printf("ids_edge_daemon active | epoch=%u | uart=%s | can=%s | udp=:%u -> %s:%u\n",
                boot_epoch,
                transports.uart_open() ? uart_dev.c_str() : "off",
                transports.can_open() ? can_iface.c_str() : "off",
                udp_rx_port,
                udp_tx_ip.c_str(),
                udp_tx_port);

    uint64_t last_net_us = 0ULL;
    uint32_t tx_seq = 1U;

    while (g_running.load()) {
        const uint64_t now_us = steady_now_us();
        transports.poll_all(engine, now_us);
        engine.tick(now_us);

        if ((now_us - last_net_us) >= 1000000ULL) {
            last_net_us = now_us;
            ids_edge::NetHealthSnapshot net_snap{};
            ids::DetectionEvent net_ev{};
            bool net_alert = false;
            (void)net_mon.sample_and_evaluate(now_us, net_snap, net_ev, net_alert);
            if (net_alert) {
                std::fprintf(stderr, "[EDGE-NET-ALERT] %s | %s\n",
                             ids::to_string(net_ev.attack_type),
                             net_ev.detail.data());
                ids::wire::WireFrame wf{};
                wf.msg_type = ids::wire::WireMsgType::kAlert;
                wf.node_id = 0x0020U;
                wf.seq_num = tx_seq++;
                wf.timestamp_us = now_us;
                wf.payload_len = ids::wire::pack_alert(net_ev, wf.payload.data(), wf.payload.size());
                transports.broadcast_wire_frame(wf, cfg.hmac_key);
                (void)audit_file.append_record(engine.audit_ledger().append(net_ev));
            }

            // Emit authenticated heartbeat to direct MCU/ROS2 unless acting as transparent master relay
            if (!bridge_udp_uart) {
                ids::wire::WireFrame hb{};
                hb.msg_type = ids::wire::WireMsgType::kHeartbeat;
                hb.node_id = 0x0020U;
                hb.seq_num = tx_seq++;
                hb.timestamp_us = now_us;
                transports.broadcast_wire_frame(hb, cfg.hmac_key);
            }

            const auto snap = engine.snapshot(now_us);
            char ipc_buf[256]{};
            std::snprintf(ipc_buf,
                          sizeof(ipc_buf),
                          "{\"type\":\"edge_status\",\"state\":\"%s\",\"sto\":%d,\"can_hz\":%u,\"syn_recv\":%u,\"rx_bps\":%llu,\"alerts\":%llu}\n",
                          ids::to_string(snap.state),
                          snap.sto_allow_actuators ? 1 : 0,
                          static_cast<unsigned int>(snap.can_rate_hz),
                          static_cast<unsigned int>(net_snap.tcp_syn_recv),
                          static_cast<unsigned long long>(net_snap.rx_bytes_per_sec),
                          static_cast<unsigned long long>(snap.total_alerts));
            transports.broadcast_ipc_line(ipc_buf);
        }

        ids::DetectionEvent ev{};
        while (engine.pop_event(ev)) {
            std::fprintf(stderr, "[EDGE-ALERT] %s | %s\n",
                         ids::to_string(ev.attack_type),
                         ev.detail.data());
            const bool suppress_loop =
                bridge_udp_uart &&
                (std::strncmp(ev.source.data(), "edge_mcu", 8U) == 0 ||
                 std::strncmp(ev.source.data(), "safety_interlock", 16U) == 0);
            if (!suppress_loop) {
                ids::wire::WireFrame wf{};
                wf.msg_type = ids::wire::WireMsgType::kAlert;
                wf.node_id = 0x0020U;
                wf.seq_num = tx_seq++;
                wf.timestamp_us = now_us;
                wf.payload_len = ids::wire::pack_alert(ev, wf.payload.data(), wf.payload.size());
                transports.broadcast_wire_frame(wf, cfg.hmac_key);
            }
        }

        ids::AuditRecord rec{};
        while (engine.audit_ledger().pop_pending(rec)) {
            (void)audit_file.append_record(rec);
        }

        if (once) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }

    return 0;
}
