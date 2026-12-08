// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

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
#include <chrono>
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

constexpr size_t kMaxClients = 32U;
constexpr size_t kMaxClientRxBytes = 16384U;
constexpr size_t kMaxClientTxBytes = 65536U;
constexpr int kMaxFailedAuthBeforeCooldown = 5;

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

// Bounded JSON string field extractor handling escaped quotes & whitespace cleanly.
std::string extract_json_field(const std::string& json_str, const std::string& field) {
    const std::string pat = "\"" + field + "\"";
    size_t search_from = 0U;
    while (search_from < json_str.size()) {
        const auto p = json_str.find(pat, search_from);
        if (p == std::string::npos) {
            return {};
        }
        size_t pos = p + pat.size();
        while (pos < json_str.size() && std::isspace(static_cast<unsigned char>(json_str[pos])) != 0) {
            ++pos;
        }
        if (pos >= json_str.size() || json_str[pos] != ':') {
            search_from = p + pat.size();
            continue;
        }
        ++pos;
        while (pos < json_str.size() && std::isspace(static_cast<unsigned char>(json_str[pos])) != 0) {
            ++pos;
        }
        if (pos >= json_str.size() || json_str[pos] != '"') {
            return {};
        }
        ++pos;
        std::string out;
        while (pos < json_str.size()) {
            const char ch = json_str[pos++];
            if (ch == '\\' && pos < json_str.size()) {
                out.push_back(json_str[pos++]);
            } else if (ch == '"') {
                return out;
            } else {
                out.push_back(ch);
            }
        }
        return {};
    }
    return {};
}

bool is_loopback_addr(const std::string& addr) {
    return addr == "127.0.0.1" || addr == "localhost" || addr == "::1";
}

bool is_origin_allowed(const std::string& origin,
                       const std::string& host_hdr,
                       const std::string& bind_addr) {
    if (origin.empty()) {
        return true; // Allow non-browser CLI/health clients without Origin header
    }
    std::string cleaned = origin;
    if (cleaned.rfind("https://", 0) == 0) {
        cleaned = cleaned.substr(8U);
    } else if (cleaned.rfind("http://", 0) == 0) {
        cleaned = cleaned.substr(7U);
    } else {
        return false;
    }
    const auto slash = cleaned.find('/');
    if (slash != std::string::npos) {
        cleaned = cleaned.substr(0, slash);
    }
    if (!host_hdr.empty() && cleaned == host_hdr) {
        return true;
    }
    const auto colon = cleaned.rfind(':');
    const std::string origin_host = (colon != std::string::npos) ? cleaned.substr(0, colon) : cleaned;
    if (is_loopback_addr(bind_addr)) {
        return is_loopback_addr(origin_host);
    }
    return origin_host == bind_addr;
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
        wake_poll_loop();
        if (listen_fd_ >= 0) {
            shutdown(listen_fd_, SHUT_RDWR);
            close(listen_fd_);
            listen_fd_ = -1;
        }
        if (server_thread_.joinable()) {
            server_thread_.join();
        }
        if (wake_fds_[0] >= 0) {
            close(wake_fds_[0]);
        }
        if (wake_fds_[1] >= 0) {
            close(wake_fds_[1]);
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
        std::vector<uint8_t> tx_buf{};
        std::chrono::steady_clock::time_point connected_at{std::chrono::steady_clock::now()};
        int failed_auths{0};
        std::chrono::steady_clock::time_point auth_cooldown_until{};
    };

    bool start_server() {
        if (pipe(wake_fds_) != 0) {
            wake_fds_[0] = -1;
            wake_fds_[1] = -1;
        } else {
            for (int wfd : wake_fds_) {
                const int fl = fcntl(wfd, F_GETFL, 0);
                if (fl >= 0) {
                    (void)fcntl(wfd, F_SETFL, fl | O_NONBLOCK);
                }
            }
        }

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

    void wake_poll_loop() const noexcept {
        if (wake_fds_[1] >= 0) {
            const uint8_t b = 1U;
            const ssize_t wr = write(wake_fds_[1], &b, 1U);
            (void)wr;
        }
    }

    static void build_ws_text_frame(const std::string& text, std::vector<uint8_t>& out_frame) {
        if (text.size() > 65535U) {
            return;
        }
        out_frame.push_back(0x81U); // FIN + text opcode
        if (text.size() <= 125U) {
            out_frame.push_back(static_cast<uint8_t>(text.size()));
        } else {
            out_frame.push_back(126U);
            out_frame.push_back(static_cast<uint8_t>((text.size() >> 8U) & 0xFFU));
            out_frame.push_back(static_cast<uint8_t>(text.size() & 0xFFU));
        }
        out_frame.insert(out_frame.end(), text.begin(), text.end());
    }

    static void enqueue_raw_unlocked(ClientConn& c, const uint8_t* data, size_t len) {
        if (c.fd < 0 || len == 0U) {
            return;
        }
        if (c.tx_buf.size() + len > kMaxClientTxBytes) {
            // Backpressure protection: drop stalled client instead of blocking ROS callbacks.
            close(c.fd);
            c.fd = -1;
            c.tx_buf.clear();
            return;
        }
        c.tx_buf.insert(c.tx_buf.end(), data, data + len);
    }

    void broadcast_ws(const std::string& json_payload) {
        std::vector<uint8_t> frame;
        frame.reserve(json_payload.size() + 8U);
        build_ws_text_frame(json_payload, frame);
        if (frame.empty()) {
            return;
        }
        std::lock_guard<std::mutex> lock(clients_mutex_);
        bool any = false;
        for (auto& c : clients_) {
            if (c.is_ws && c.fd >= 0) {
                enqueue_raw_unlocked(c, frame.data(), frame.size());
                any = true;
            }
        }
        if (any) {
            wake_poll_loop();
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
        const std::string origin = extract_header_ci(headers, "origin");
        const std::string host_hdr = extract_header_ci(headers, "host");

        if (!ws_key.empty() && !upgrade.empty()) {
            if (!is_origin_allowed(origin, host_hdr, bind_addr_)) {
                const std::string forbidden =
                    "HTTP/1.1 403 Forbidden\r\n"
                    "Content-Type: text/plain\r\n"
                    "Content-Length: 14\r\n"
                    "Connection: close\r\n\r\nOrigin denied\n";
                enqueue_raw_unlocked(
                    c, reinterpret_cast<const uint8_t*>(forbidden.data()), forbidden.size());
                c.rx_buf.clear();
                return;
            }
            const std::string accept_src = ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
            const auto digest = sha1_raw(accept_src);
            const std::string accept_b64 = base64_encode(digest.data(), digest.size());
            const std::string resp =
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Accept: " + accept_b64 + "\r\n\r\n";
            enqueue_raw_unlocked(c, reinterpret_cast<const uint8_t*>(resp.data()), resp.size());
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
        const std::string resp =
            status_line +
            "Content-Type: " + content_type + "\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "X-Frame-Options: DENY\r\n"
            "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:\r\n"
            "Cache-Control: no-store\r\n"
            "Content-Length: " + std::to_string(body.size()) + "\r\n"
            "Connection: close\r\n\r\n" + body;
        enqueue_raw_unlocked(c, reinterpret_cast<const uint8_t*>(resp.data()), resp.size());
        c.rx_buf.clear();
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
                const uint8_t pong[2] = {0x8AU, 0x00U};
                enqueue_raw_unlocked(c, pong, sizeof(pong));
                continue;
            }
            if (opcode == 0x1U) {
                dispatch_ws_control_unlocked(c, msg);
            }
        }
    }

    void dispatch_ws_control_unlocked(ClientConn& c, const std::string& payload) {
        const auto send_ack_to_client = [&](const std::string& json_ack) {
            std::vector<uint8_t> frame;
            build_ws_text_frame(json_ack, frame);
            enqueue_raw_unlocked(c, frame.data(), frame.size());
        };

        const auto now_tp = std::chrono::steady_clock::now();
        if (now_tp < c.auth_cooldown_until) {
            send_ack_to_client("{\"msg_type\":\"control_ack\",\"accepted\":false,\"message\":\"Rate limited: retry later\"}");
            return;
        }

        const std::string action = extract_json_field(payload, "action");
        const std::string token = extract_json_field(payload, "token");
        if (action != "ESTOP" && action != "REARM" && action != "ARM") {
            send_ack_to_client("{\"msg_type\":\"control_ack\",\"accepted\":false,\"message\":\"Unsupported action\"}");
            return;
        }
        if (token.empty()) {
            ++c.failed_auths;
            send_ack_to_client("{\"msg_type\":\"control_ack\",\"accepted\":false,\"message\":\"Empty operator token rejected\"}");
            return;
        }
        if (!safety_client_->service_is_ready()) {
            send_ack_to_client("{\"msg_type\":\"control_ack\",\"accepted\":false,\"message\":\"IDS service unavailable\"}");
            return;
        }
        auto req = std::make_shared<ids_msgs::srv::SafetyCommand::Request>();
        req->action = action;
        req->auth_token = token;
        req->reason = "SOC Operator WebSocket Command";

        const int client_fd = c.fd;
        safety_client_->async_send_request(
            req,
            [this, client_fd](rclcpp::Client<ids_msgs::srv::SafetyCommand>::SharedFuture fut) {
                const auto resp = fut.get();
                {
                    std::lock_guard<std::mutex> lock(clients_mutex_);
                    for (auto& cl : clients_) {
                        if (cl.fd == client_fd) {
                            if (resp->accepted) {
                                cl.failed_auths = 0;
                            } else if (++cl.failed_auths >= kMaxFailedAuthBeforeCooldown) {
                                cl.auth_cooldown_until =
                                    std::chrono::steady_clock::now() + std::chrono::seconds(10);
                            }
                            break;
                        }
                    }
                }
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
                if (wake_fds_[0] >= 0) {
                    pfds.push_back(pollfd{wake_fds_[0], POLLIN, 0});
                }
                for (const auto& c : clients_) {
                    if (c.fd >= 0) {
                        const short ev = static_cast<short>(POLLIN | (!c.tx_buf.empty() ? POLLOUT : 0));
                        pfds.push_back(pollfd{c.fd, ev, 0});
                    }
                }
            }
            const int rc = poll(pfds.data(), pfds.size(), 50);
            if (rc < 0 && errno != EINTR) {
                break;
            }

            std::lock_guard<std::mutex> lock(clients_mutex_);
            const auto now_tp = std::chrono::steady_clock::now();
            size_t client_pfd_start = 1U;
            if (wake_fds_[0] >= 0) {
                if (pfds.size() > 1U && (pfds[1].revents & POLLIN) != 0) {
                    uint8_t drain[64];
                    while (read(wake_fds_[0], drain, sizeof(drain)) > 0) {}
                }
                client_pfd_start = 2U;
            }

            if (!pfds.empty() && (pfds[0].revents & POLLIN) != 0) {
                while (clients_.size() < kMaxClients) {
                    const int cfd = accept(listen_fd_, nullptr, nullptr);
                    if (cfd < 0) {
                        break;
                    }
                    const int flags = fcntl(cfd, F_GETFL, 0);
                    if (flags >= 0) {
                        (void)fcntl(cfd, F_SETFL, flags | O_NONBLOCK);
                    }
                    clients_.push_back(ClientConn{cfd, false, {}, {}, now_tp, 0, {}});
                }
            }

            for (size_t i = client_pfd_start; i < pfds.size(); ++i) {
                const int fd = pfds[i].fd;
                const short revents = pfds[i].revents;
                for (auto& c : clients_) {
                    if (c.fd != fd) {
                        continue;
                    }
                    if ((revents & POLLIN) != 0) {
                        uint8_t buf[2048];
                        const ssize_t n = recv(fd, buf, sizeof(buf), 0);
                        if (n <= 0) {
                            close(fd);
                            c.fd = -1;
                            break;
                        }
                        if (c.rx_buf.size() + static_cast<size_t>(n) > kMaxClientRxBytes) {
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
                    }
                    if (c.fd >= 0 && (revents & POLLOUT) != 0 && !c.tx_buf.empty()) {
                        const ssize_t n = send(c.fd, c.tx_buf.data(), c.tx_buf.size(), MSG_NOSIGNAL);
                        if (n > 0) {
                            c.tx_buf.erase(c.tx_buf.begin(), c.tx_buf.begin() + n);
                            if (c.tx_buf.empty() && !c.is_ws) {
                                close(c.fd);
                                c.fd = -1;
                            }
                        } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                            close(c.fd);
                            c.fd = -1;
                        }
                    }
                    if (c.fd >= 0 && (revents & (POLLERR | POLLHUP)) != 0) {
                        close(c.fd);
                        c.fd = -1;
                    }
                    break;
                }
            }

            for (auto& c : clients_) {
                if (c.fd >= 0 && !c.is_ws && c.tx_buf.empty() &&
                    (now_tp - c.connected_at) > std::chrono::seconds(5)) {
                    close(c.fd);
                    c.fd = -1;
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
    int wake_fds_[2]{-1, -1};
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
