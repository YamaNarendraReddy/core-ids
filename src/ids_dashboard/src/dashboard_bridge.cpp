#include "ids_msgs/msg/detection_event.hpp"
#include "ids_msgs/msg/system_status.hpp"
#include "ids_msgs/srv/safety_command.hpp"

#include <ament_index_cpp/get_package_share_directory.hpp>
#include <rclcpp/rclcpp.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

std::string json_escape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
        case '"':
            out += "\\\"";
            break;
        case '\\':
            out += "\\\\";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        case '\t':
            out += "\\t";
            break;
        default:
            if (c < 0x20U) {
                out += ' ';
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    return out;
}

// Compact RFC 3174 SHA-1 solely for RFC 6455 Sec-WebSocket-Accept handshake.
std::array<uint8_t, 20> sha1_raw(const std::string& input) {
    auto rotl = [](uint32_t v, uint32_t n) { return (v << n) | (v >> (32U - n)); };
    uint32_t h[5] = {0x67452301U, 0xEFCDAB89U, 0x98BADCFEU, 0x10325476U, 0xC3D2E1F0U};

    std::vector<uint8_t> msg(input.begin(), input.end());
    const uint64_t bit_len = static_cast<uint64_t>(msg.size()) * 8ULL;
    msg.push_back(0x80U);
    while ((msg.size() % 64U) != 56U) {
        msg.push_back(0x00U);
    }
    for (int i = 7; i >= 0; --i) {
        msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFFULL));
    }

    for (size_t off = 0; off < msg.size(); off += 64U) {
        uint32_t w[80]{};
        for (size_t i = 0; i < 16U; ++i) {
            w[i] = (static_cast<uint32_t>(msg[off + i * 4U]) << 24U) |
                   (static_cast<uint32_t>(msg[off + i * 4U + 1U]) << 16U) |
                   (static_cast<uint32_t>(msg[off + i * 4U + 2U]) << 8U) |
                   static_cast<uint32_t>(msg[off + i * 4U + 3U]);
        }
        for (size_t i = 16U; i < 80U; ++i) {
            w[i] = rotl(w[i - 3U] ^ w[i - 8U] ^ w[i - 14U] ^ w[i - 16U], 1U);
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (size_t i = 0; i < 80U; ++i) {
            uint32_t f = 0U, k = 0U;
            if (i < 20U) {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999U;
            } else if (i < 40U) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1U;
            } else if (i < 60U) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCU;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6U;
            }
            const uint32_t tmp = rotl(a, 5U) + f + e + k + w[i];
            e = d;
            d = c;
            c = rotl(b, 30U);
            b = a;
            a = tmp;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
    }

    std::array<uint8_t, 20> out{};
    for (size_t i = 0; i < 5U; ++i) {
        out[i * 4U] = static_cast<uint8_t>((h[i] >> 24U) & 0xFFU);
        out[i * 4U + 1U] = static_cast<uint8_t>((h[i] >> 16U) & 0xFFU);
        out[i * 4U + 2U] = static_cast<uint8_t>((h[i] >> 8U) & 0xFFU);
        out[i * 4U + 3U] = static_cast<uint8_t>(h[i] & 0xFFU);
    }
    return out;
}

std::string base64_encode(const uint8_t* data, size_t len) {
    static constexpr char kTbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2U) / 3U) * 4U);
    for (size_t i = 0; i < len; i += 3U) {
        const uint32_t b0 = data[i];
        const uint32_t b1 = (i + 1U < len) ? data[i + 1U] : 0U;
        const uint32_t b2 = (i + 2U < len) ? data[i + 2U] : 0U;
        const uint32_t tri = (b0 << 16U) | (b1 << 8U) | b2;
        out.push_back(kTbl[(tri >> 18U) & 0x3FU]);
        out.push_back(kTbl[(tri >> 12U) & 0x3FU]);
        out.push_back((i + 1U < len) ? kTbl[(tri >> 6U) & 0x3FU] : '=');
        out.push_back((i + 2U < len) ? kTbl[tri & 0x3FU] : '=');
    }
    return out;
}

std::string load_file_str(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f.is_open()) {
        return {};
    }
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

std::string extract_header_ci(const std::string& req, const std::string& key_lower) {
    std::istringstream ss(req);
    std::string line;
    while (std::getline(ss, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        const auto colon = line.find(':');
        if (colon == std::string::npos) {
            continue;
        }
        std::string k = line.substr(0, colon);
        for (char& ch : k) {
            ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        }
        if (k == key_lower) {
            std::string v = line.substr(colon + 1U);
            const auto first = v.find_first_not_of(" \t");
            return (first == std::string::npos) ? std::string{} : v.substr(first);
        }
    }
    return {};
}

// Simple JSON field parser for fixed control payload {"action":"...","token":"..."}
std::string extract_json_field(const std::string& json_str, const std::string& field) {
    const std::string pat = "\"" + field + "\"";
    const auto p = json_str.find(pat);
    if (p == std::string::npos) {
        return {};
    }
    const auto colon = json_str.find(':', p + pat.size());
    if (colon == std::string::npos) {
        return {};
    }
    const auto q1 = json_str.find('"', colon + 1U);
    if (q1 == std::string::npos) {
        return {};
    }
    const auto q2 = json_str.find('"', q1 + 1U);
    if (q2 == std::string::npos) {
        return {};
    }
    return json_str.substr(q1 + 1U, q2 - (q1 + 1U));
}

} // namespace

class DashboardBridge : public rclcpp::Node {
public:
    DashboardBridge() : Node("ids_dashboard_bridge") {
        declare_parameter("port", 8080);
        declare_parameter("bind_addr", std::string("127.0.0.1"));
        declare_parameter("web_dir", std::string(""));

        port_ = static_cast<uint16_t>(get_parameter("port").as_int());
        bind_addr_ = get_parameter("bind_addr").as_string();
        std::string web_dir = get_parameter("web_dir").as_string();
        if (web_dir.empty()) {
            try {
                web_dir = ament_index_cpp::get_package_share_directory("ids_dashboard") + "/web";
            } catch (...) {
                web_dir = "src/ids_dashboard/web";
            }
        }
        index_html_ = load_file_str(web_dir + "/index.html");
        dashboard_js_ = load_file_str(web_dir + "/dashboard.js");

        event_sub_ = create_subscription<ids_msgs::msg::DetectionEvent>(
            "/ids/events", 50,
            std::bind(&DashboardBridge::on_event, this, std::placeholders::_1));
        status_sub_ = create_subscription<ids_msgs::msg::SystemStatus>(
            "/ids/status", 20,
            std::bind(&DashboardBridge::on_status, this, std::placeholders::_1));
        safety_client_ = create_client<ids_msgs::srv::SafetyCommand>("/ids/safety_command");

        if (!start_server()) {
            RCLCPP_ERROR(get_logger(), "Failed to bind SOC HTTP/WS server on %s:%u",
                         bind_addr_.c_str(), port_);
        } else {
            RCLCPP_INFO(get_logger(), "Hardened SOC HTTP+WebSocket server listening on http://%s:%u",
                        bind_addr_.c_str(), port_);
            server_thread_ = std::thread(&DashboardBridge::server_loop, this);
        }
    }

    ~DashboardBridge() override {
        running_.store(false);
        if (listen_fd_ >= 0) {
            shutdown(listen_fd_, SHUT_RDWR);
            close(listen_fd_);
        }
        if (server_thread_.joinable()) {
            server_thread_.join();
        }
        std::lock_guard<std::mutex> lock(clients_mutex_);
        for (auto& c : clients_) {
            if (c.fd >= 0) {
                close(c.fd);
            }
        }
    }

private:
    struct ClientConn {
        int fd{-1};
        bool is_ws{false};
        std::vector<uint8_t> rx_buf{};
    };

    bool start_server() {
        listen_fd_ = socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ < 0) {
            return false;
        }
        int reuse = 1;
        (void)setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        const int flags = fcntl(listen_fd_, F_GETFL, 0);
        if (flags >= 0) {
            (void)fcntl(listen_fd_, F_SETFL, flags | O_NONBLOCK);
        }

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port_);
        if (inet_pton(AF_INET, bind_addr_.c_str(), &addr.sin_addr) != 1) {
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        }
        if (bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 ||
            listen(listen_fd_, 16) < 0) {
            close(listen_fd_);
            listen_fd_ = -1;
            return false;
        }
        running_.store(true);
        return true;
    }

    static bool send_all(int fd, const void* data, size_t len) {
        const uint8_t* p = static_cast<const uint8_t*>(data);
        size_t sent = 0U;
        while (sent < len) {
            const ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    continue;
                }
                return false;
            }
            sent += static_cast<size_t>(n);
        }
        return true;
    }

    static void send_ws_text(int fd, const std::string& text) {
        std::vector<uint8_t> frame;
        frame.reserve(text.size() + 10U);
        frame.push_back(0x81U); // FIN + text opcode
        if (text.size() <= 125U) {
            frame.push_back(static_cast<uint8_t>(text.size()));
        } else if (text.size() <= 65535U) {
            frame.push_back(126U);
            frame.push_back(static_cast<uint8_t>((text.size() >> 8U) & 0xFFU));
            frame.push_back(static_cast<uint8_t>(text.size() & 0xFFU));
        } else {
            return;
        }
        frame.insert(frame.end(), text.begin(), text.end());
        (void)send_all(fd, frame.data(), frame.size());
    }

    void broadcast_ws(const std::string& json_payload) {
        std::lock_guard<std::mutex> lock(clients_mutex_);
        for (const auto& c : clients_) {
            if (c.is_ws) {
                send_ws_text(c.fd, json_payload);
            }
        }
    }

    void handle_http_or_upgrade(ClientConn& c) {
        const std::string raw(c.rx_buf.begin(), c.rx_buf.end());
        const auto hdr_end = raw.find("\r\n\r\n");
        if (hdr_end == std::string::npos) {
            return;
        }
        const std::string headers = raw.substr(0, hdr_end);
        const std::string ws_key = extract_header_ci(headers, "sec-websocket-key");
        const std::string upgrade = extract_header_ci(headers, "upgrade");

        if (!ws_key.empty() && !upgrade.empty()) {
            const std::string accept_src = ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
            const auto digest = sha1_raw(accept_src);
            const std::string accept_b64 = base64_encode(digest.data(), digest.size());
            const std::string resp =
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Accept: " + accept_b64 + "\r\n\r\n";
            (void)send_all(c.fd, resp.data(), resp.size());
            c.is_ws = true;
            c.rx_buf.erase(c.rx_buf.begin(), c.rx_buf.begin() + static_cast<long>(hdr_end + 4U));
            return;
        }

        // Static HTTP routes (no arbitrary filesystem traversal)
        std::string status_line = "HTTP/1.1 200 OK\r\n";
        std::string content_type = "text/html; charset=utf-8";
        std::string body = index_html_;
        if (headers.rfind("GET /dashboard.js ", 0) == 0) {
            content_type = "application/javascript; charset=utf-8";
            body = dashboard_js_;
        } else if (headers.rfind("GET / ", 0) != 0 && headers.rfind("GET /index.html ", 0) != 0) {
            status_line = "HTTP/1.1 404 Not Found\r\n";
            content_type = "text/plain";
            body = "Not Found";
        }
        if (body.empty() && status_line.find("200") != std::string::npos) {
            status_line = "HTTP/1.1 500 Internal Server Error\r\n";
            content_type = "text/plain";
            body = "Dashboard assets unavailable";
        }
        const std::string resp = status_line +
                                 "Content-Type: " + content_type + "\r\n"
                                 "X-Content-Type-Options: nosniff\r\n"
                                 "Cache-Control: no-store\r\n"
                                 "Content-Length: " + std::to_string(body.size()) + "\r\n"
                                 "Connection: close\r\n\r\n" + body;
        (void)send_all(c.fd, resp.data(), resp.size());
        close(c.fd);
        c.fd = -1;
    }

    void handle_ws_frames(ClientConn& c) {
        while (c.rx_buf.size() >= 2U) {
            const uint8_t opcode = static_cast<uint8_t>(c.rx_buf[0] & 0x0FU);
            const bool masked = (c.rx_buf[1] & 0x80U) != 0U;
            uint64_t plen = static_cast<uint64_t>(c.rx_buf[1] & 0x7FU);
            size_t pos = 2U;
            if (plen == 126U) {
                if (c.rx_buf.size() < 4U) {
                    return;
                }
                plen = (static_cast<uint64_t>(c.rx_buf[2]) << 8U) | c.rx_buf[3];
                pos = 4U;
            } else if (plen == 127U || plen > 4096U) {
                close(c.fd);
                c.fd = -1;
                return;
            }
            const size_t mask_bytes = masked ? 4U : 0U;
            if (c.rx_buf.size() < (pos + mask_bytes + plen)) {
                return;
            }
            std::string msg(static_cast<size_t>(plen), '\0');
            for (size_t i = 0; i < plen; ++i) {
                uint8_t b = c.rx_buf[pos + mask_bytes + i];
                if (masked) {
                    b ^= c.rx_buf[pos + (i % 4U)];
                }
                msg[i] = static_cast<char>(b);
            }
            c.rx_buf.erase(c.rx_buf.begin(),
                           c.rx_buf.begin() + static_cast<long>(pos + mask_bytes + plen));

            if (opcode == 0x8U) { // Close
                close(c.fd);
                c.fd = -1;
                return;
            }
            if (opcode == 0x9U) { // Ping -> Pong
                std::vector<uint8_t> pong{0x8AU, 0x00U};
                (void)send_all(c.fd, pong.data(), pong.size());
                continue;
            }
            if (opcode == 0x1U) {
                dispatch_ws_control(c.fd, msg);
            }
        }
    }

    void dispatch_ws_control(int client_fd, const std::string& payload) {
        const std::string action = extract_json_field(payload, "action");
        const std::string token = extract_json_field(payload, "token");
        if (action != "ESTOP" && action != "REARM" && action != "ARM") {
            send_ws_text(client_fd, "{\"msg_type\":\"control_ack\",\"accepted\":false,\"message\":\"Unsupported action\"}");
            return;
        }
        if (!safety_client_->service_is_ready()) {
            send_ws_text(client_fd, "{\"msg_type\":\"control_ack\",\"accepted\":false,\"message\":\"IDS service unavailable\"}");
            return;
        }
        auto req = std::make_shared<ids_msgs::srv::SafetyCommand::Request>();
        req->action = action;
        req->auth_token = token;
        req->reason = "SOC Operator WebSocket Command";

        safety_client_->async_send_request(
            req,
            [this](rclcpp::Client<ids_msgs::srv::SafetyCommand>::SharedFuture fut) {
                const auto resp = fut.get();
                const std::string ack =
                    "{\"msg_type\":\"control_ack\",\"accepted\":" +
                    std::string(resp->accepted ? "true" : "false") +
                    ",\"state\":\"" + json_escape(resp->current_state) + "\"" +
                    ",\"message\":\"" + json_escape(resp->message) + "\"}";
                broadcast_ws(ack);
            });
    }

    void server_loop() {
        while (running_.load()) {
            std::vector<pollfd> pfds;
            {
                std::lock_guard<std::mutex> lock(clients_mutex_);
                pfds.push_back(pollfd{listen_fd_, POLLIN, 0});
                for (const auto& c : clients_) {
                    if (c.fd >= 0) {
                        pfds.push_back(pollfd{c.fd, POLLIN, 0});
                    }
                }
            }
            const int rc = poll(pfds.data(), pfds.size(), 50);
            if (rc <= 0) {
                continue;
            }

            std::lock_guard<std::mutex> lock(clients_mutex_);
            if ((pfds[0].revents & POLLIN) != 0) {
                const int cfd = accept(listen_fd_, nullptr, nullptr);
                if (cfd >= 0) {
                    const int flags = fcntl(cfd, F_GETFL, 0);
                    if (flags >= 0) {
                        (void)fcntl(cfd, F_SETFL, flags | O_NONBLOCK);
                    }
                    clients_.push_back(ClientConn{cfd, false, {}});
                }
            }

            for (size_t i = 1U; i < pfds.size(); ++i) {
                if ((pfds[i].revents & (POLLIN | POLLERR | POLLHUP)) == 0) {
                    continue;
                }
                const int fd = pfds[i].fd;
                for (auto& c : clients_) {
                    if (c.fd != fd) {
                        continue;
                    }
                    uint8_t buf[2048];
                    const ssize_t n = recv(fd, buf, sizeof(buf), 0);
                    if (n <= 0) {
                        close(fd);
                        c.fd = -1;
                        break;
                    }
                    if (c.rx_buf.size() + static_cast<size_t>(n) > 16384U) {
                        close(fd);
                        c.fd = -1;
                        break;
                    }
                    c.rx_buf.insert(c.rx_buf.end(), buf, buf + n);
                    if (!c.is_ws) {
                        handle_http_or_upgrade(c);
                    } else {
                        handle_ws_frames(c);
                    }
                    break;
                }
            }
            clients_.erase(
                std::remove_if(clients_.begin(), clients_.end(),
                               [](const ClientConn& c) { return c.fd < 0; }),
                clients_.end());
        }
    }

    void on_event(const ids_msgs::msg::DetectionEvent::SharedPtr msg) {
        std::ostringstream os;
        os << "{\"msg_type\":\"alert\""
           << ",\"attack_type\":\"" << json_escape(msg->attack_type) << "\""
           << ",\"tier\":" << static_cast<int>(msg->tier)
           << ",\"severity\":" << static_cast<int>(msg->severity)
           << ",\"confidence\":" << msg->confidence
           << ",\"topic\":\"" << json_escape(msg->source_topic) << "\""
           << ",\"platform\":\"" << json_escape(msg->target_platform) << "\""
           << ",\"metric\":" << msg->metric_value
           << ",\"threshold\":" << msg->threshold
           << ",\"detail\":\"" << json_escape(msg->detail) << "\"}";
        broadcast_ws(os.str());
    }

    void on_status(const ids_msgs::msg::SystemStatus::SharedPtr msg) {
        std::ostringstream os;
        os << "{\"msg_type\":\"status\""
           << ",\"state\":\"" << json_escape(msg->state) << "\""
           << ",\"sto_allow\":" << (msg->sto_allow_actuators ? "true" : "false")
           << ",\"cmd_vel_rate\":" << msg->cmd_vel_rate
           << ",\"scan_rate\":" << msg->scan_rate
           << ",\"odom_rate\":" << msg->odom_rate
           << ",\"can_rate\":" << msg->can_rate
           << ",\"kalman_chi2\":" << msg->kalman_chi2
           << ",\"cusum_score\":" << msg->cusum_score
           << ",\"total_alerts\":" << msg->total_alerts
           << ",\"wire_rejected\":" << msg->wire_rejected
           << ",\"platform\":\"" << json_escape(msg->platform_type) << "\"}";
        broadcast_ws(os.str());
    }

    uint16_t port_{8080U};
    std::string bind_addr_{"127.0.0.1"};
    std::string index_html_{};
    std::string dashboard_js_{};

    int listen_fd_{-1};
    std::atomic<bool> running_{false};
    std::thread server_thread_;
    std::mutex clients_mutex_;
    std::vector<ClientConn> clients_;

    rclcpp::Subscription<ids_msgs::msg::DetectionEvent>::SharedPtr event_sub_;
    rclcpp::Subscription<ids_msgs::msg::SystemStatus>::SharedPtr status_sub_;
    rclcpp::Client<ids_msgs::srv::SafetyCommand>::SharedPtr safety_client_;
};

int main(int argc, char** argv) {
    rclcpp::init(argc, argv);
    rclcpp::spin(std::make_shared<DashboardBridge>());
    rclcpp::shutdown();
    return 0;
}
