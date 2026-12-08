// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_edge/transports.hpp"
#include "ids_embedded/sha256_hmac.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <linux/can.h>
#include <linux/can/raw.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <termios.h>
#include <unistd.h>

namespace ids_edge {

namespace {

speed_t baud_to_speed(int baud) noexcept {
    switch (baud) {
    case 9600:
        return B9600;
    case 57600:
        return B57600;
    case 230400:
        return B230400;
    case 460800:
        return B460800;
    case 921600:
        return B921600;
    default:
        return B115200;
    }
}

void set_nonblocking(int fd) noexcept {
    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
}

} // namespace

EdgeTransports::~EdgeTransports() noexcept {
    if (uart_fd_ >= 0) {
        close(uart_fd_);
    }
    if (can_fd_ >= 0) {
        close(can_fd_);
    }
    if (udp_fd_ >= 0) {
        close(udp_fd_);
    }
    for (int cfd : ipc_clients_) {
        if (cfd >= 0) {
            close(cfd);
        }
    }
    if (ipc_listen_fd_ >= 0) {
        close(ipc_listen_fd_);
    }
    if (!ipc_path_.empty()) {
        unlink(ipc_path_.c_str());
    }
}

bool EdgeTransports::open_uart(const std::string& device, int baud) {
    const int fd = open(device.c_str(), O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) {
        return false;
    }
    termios tty{};
    if (tcgetattr(fd, &tty) != 0) {
        close(fd);
        return false;
    }
    cfmakeraw(&tty);
    const speed_t sp = baud_to_speed(baud);
    cfsetispeed(&tty, sp);
    cfsetospeed(&tty, sp);
    tty.c_cflag |= (CLOCAL | CREAD);
    tty.c_cc[VMIN] = 0;
    tty.c_cc[VTIME] = 0;
    if (tcsetattr(fd, TCSANOW, &tty) != 0) {
        close(fd);
        return false;
    }
    uart_fd_ = fd;
    return true;
}

bool EdgeTransports::open_can(const std::string& iface_name) {
    const int fd = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    if (fd < 0) {
        return false;
    }
    ifreq ifr{};
    std::strncpy(ifr.ifr_name, iface_name.c_str(), IFNAMSIZ - 1U);
    if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) {
        close(fd);
        return false;
    }
    sockaddr_can addr{};
    addr.can_family = AF_CAN;
    addr.can_ifindex = ifr.ifr_ifindex;
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        close(fd);
        return false;
    }
    int ts_on = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, &ts_on, sizeof(ts_on));
    set_nonblocking(fd);
    can_fd_ = fd;
    return true;
}

bool EdgeTransports::open_udp(uint16_t rx_port, const std::string& tx_ip, uint16_t tx_port) {
    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return false;
    }
    int reuse = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(rx_port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        close(fd);
        return false;
    }
    set_nonblocking(fd);
    udp_fd_ = fd;
    udp_tx_ip_ = tx_ip;
    udp_tx_port_ = tx_port;
    return true;
}

bool EdgeTransports::open_unix_ipc(const std::string& sock_path) {
    unlink(sock_path.c_str());
    const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (sock_path.size() >= sizeof(addr.sun_path)) {
        close(fd);
        return false;
    }
    std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1U);
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        close(fd);
        return false;
    }
    if (listen(fd, 8) < 0) {
        close(fd);
        return false;
    }
    set_nonblocking(fd);
    ipc_listen_fd_ = fd;
    ipc_path_ = sock_path;
    return true;
}

void EdgeTransports::write_uart_cobs(const uint8_t* raw, size_t raw_len) const noexcept {
    if (uart_fd_ < 0 || raw == nullptr || raw_len == 0U) {
        return;
    }
    std::array<uint8_t, ids::wire::kMaxCobsFrameBytes> cobs{};
    const size_t cobs_len = ids::wire::cobs_encode(raw, raw_len, cobs.data(), cobs.size());
    if (cobs_len > 0U && cobs_len < cobs.size()) {
        cobs[cobs_len] = 0x00U;
        const ssize_t wr = write(uart_fd_, cobs.data(), cobs_len + 1U);
        (void)wr;
    }
}

void EdgeTransports::write_udp_raw(const uint8_t* raw, size_t raw_len) const noexcept {
    if (udp_fd_ < 0 || udp_tx_ip_.empty() || udp_tx_port_ == 0U || raw == nullptr || raw_len == 0U) {
        return;
    }
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(udp_tx_port_);
    if (inet_pton(AF_INET, udp_tx_ip_.c_str(), &dst.sin_addr) == 1) {
        const ssize_t wr = sendto(udp_fd_, raw, raw_len, 0,
                                  reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
        (void)wr;
    }
}

void EdgeTransports::handle_uart_raw(const uint8_t* raw,
                                     size_t raw_len,
                                     ids::IdsEngine& engine,
                                     uint64_t now_us) {
    ids::wire::WireFrame decoded{};
    if (engine.ingest_wire_frame(raw, raw_len, now_us, &decoded) != ids::wire::DecodeStatus::kOk) {
        return;
    }
    if (decoded.msg_type == ids::wire::WireMsgType::kStatusReport) {
        ids::EngineSnapshot mcu_snap{};
        if (ids::wire::unpack_status(decoded.payload.data(), decoded.payload_len, mcu_snap)) {
            char ipc_line[192]{};
            std::snprintf(ipc_line,
                          sizeof(ipc_line),
                          "{\"type\":\"mcu_status\",\"node_id\":%u,\"state\":\"%s\",\"sto\":%d,\"alerts\":%llu,\"rejected\":%llu}\n",
                          static_cast<unsigned int>(decoded.node_id),
                          ids::to_string(mcu_snap.state),
                          mcu_snap.sto_allow_actuators ? 1 : 0,
                          static_cast<unsigned long long>(mcu_snap.total_alerts),
                          static_cast<unsigned long long>(mcu_snap.total_wire_rejected));
            broadcast_ipc_line(ipc_line);
        }
    }
    if (relay_udp_uart_ &&
        (decoded.msg_type == ids::wire::WireMsgType::kAlert ||
         decoded.msg_type == ids::wire::WireMsgType::kStatusReport)) {
        write_udp_raw(raw, raw_len);
    }
}

void EdgeTransports::poll_all(ids::IdsEngine& engine, uint64_t now_us) {
    // 1. Poll UART both for raw 0x00-delimited COBS and console WIRE:<hex> telemetry lines
    if (uart_fd_ >= 0) {
        std::array<uint8_t, 256> buf{};
        std::array<uint8_t, ids::wire::kMaxWireFrameBytes> raw{};
        while (true) {
            const ssize_t n = read(uart_fd_, buf.data(), buf.size());
            if (n <= 0) {
                break;
            }
            for (ssize_t i = 0; i < n; ++i) {
                const uint8_t b = buf[static_cast<size_t>(i)];
                if (b == '\n' || b == '\r') {
                    const bool is_wire_line =
                        (uart_ascii_len_ > 5U) &&
                        (std::strncmp(uart_ascii_line_.data(), "WIRE:", 5U) == 0);
                    uart_ascii_line_[uart_ascii_len_] = '\0';
                    if (is_wire_line) {
                        const char* hex_ptr = uart_ascii_line_.data() + 5U;
                        const size_t hex_len = uart_ascii_len_ - 5U;
                        std::array<uint8_t, ids::wire::kMaxCobsFrameBytes> cobs_bytes{};
                        const size_t byte_len = hex_len / 2U;
                        if (byte_len > 0U && byte_len <= cobs_bytes.size() &&
                            ids::crypto::hex_to_bytes(hex_ptr, hex_len, cobs_bytes.data(), cobs_bytes.size())) {
                            const size_t decode_in_len =
                                (cobs_bytes[byte_len - 1U] == 0x00U) ? (byte_len - 1U) : byte_len;
                            const size_t raw_len =
                                ids::wire::cobs_decode(cobs_bytes.data(), decode_in_len, raw.data(), raw.size());
                            if (raw_len > 0U) {
                                handle_uart_raw(raw.data(), raw_len, engine, now_us);
                            }
                        }
                        uart_ascii_len_ = 0U;
                        uart_rx_decoder_.reset();
                        continue;
                    }
                    uart_ascii_len_ = 0U;
                } else if (uart_ascii_len_ < uart_ascii_line_.size() - 1U && b >= 0x20U && b <= 0x7EU) {
                    uart_ascii_line_[uart_ascii_len_++] = static_cast<char>(b);
                    uart_ascii_line_[uart_ascii_len_] = '\0';
                } else {
                    uart_ascii_len_ = 0U;
                }

                const size_t raw_len = uart_rx_decoder_.feed_byte(b, raw.data(), raw.size());
                if (raw_len > 0U) {
                    handle_uart_raw(raw.data(), raw_len, engine, now_us);
                }
            }
        }
    }

    // 2. Poll SocketCAN raw frames with kernel SO_TIMESTAMP converted to steady_clock epoch
    if (can_fd_ >= 0) {
        const uint64_t real_now_us = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::system_clock::now().time_since_epoch())
                .count());
        uint64_t prev_frame_ts = 0ULL;
        can_frame cf{};
        char ctrl_buf[CMSG_SPACE(sizeof(timeval))]{};
        while (true) {
            iovec iov{};
            iov.iov_base = &cf;
            iov.iov_len = sizeof(cf);
            msghdr msg{};
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            msg.msg_control = ctrl_buf;
            msg.msg_controllen = sizeof(ctrl_buf);
            const ssize_t n = recvmsg(can_fd_, &msg, 0);
            if (n != static_cast<ssize_t>(sizeof(cf))) {
                break;
            }
            uint64_t frame_ts_us = now_us;
            for (cmsghdr* cm = CMSG_FIRSTHDR(&msg); cm != nullptr; cm = CMSG_NXTHDR(&msg, cm)) {
                if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SO_TIMESTAMP &&
                    cm->cmsg_len >= CMSG_LEN(sizeof(timeval))) {
                    timeval tv{};
                    std::memcpy(&tv, CMSG_DATA(cm), sizeof(tv));
                    const uint64_t pkt_real_us =
                        (static_cast<uint64_t>(tv.tv_sec) * 1000000ULL) +
                        static_cast<uint64_t>(tv.tv_usec);
                    if (real_now_us >= pkt_real_us) {
                        const uint64_t age = std::min<uint64_t>(real_now_us - pkt_real_us, 250000ULL);
                        frame_ts_us = (now_us > age) ? (now_us - age) : now_us;
                    }
                    break;
                }
            }
            if (frame_ts_us < prev_frame_ts) {
                frame_ts_us = prev_frame_ts;
            }
            prev_frame_ts = frame_ts_us;

            ids::CanFrame frame{};
            frame.timestamp_us = frame_ts_us;
            frame.extended_id = ((cf.can_id & CAN_EFF_FLAG) != 0U);
            frame.rtr = ((cf.can_id & CAN_RTR_FLAG) != 0U);
            frame.can_id = frame.extended_id ? (cf.can_id & CAN_EFF_MASK) : (cf.can_id & CAN_SFF_MASK);
            frame.dlc = cf.can_dlc <= 8U ? cf.can_dlc : 8U;
            std::memcpy(frame.data.data(), cf.data, frame.dlc);
            engine.on_can_frame(frame, frame_ts_us);
        }
    }

    // 3. Poll UDP WireFrames
    if (udp_fd_ >= 0) {
        std::array<uint8_t, ids::wire::kMaxWireFrameBytes> buf{};
        while (true) {
            sockaddr_in src{};
            socklen_t slen = sizeof(src);
            const ssize_t n = recvfrom(udp_fd_, buf.data(), buf.size(), 0,
                                       reinterpret_cast<sockaddr*>(&src), &slen);
            if (n <= 0) {
                break;
            }
            ids::wire::WireFrame decoded{};
            if (engine.ingest_wire_frame(buf.data(), static_cast<size_t>(n), now_us, &decoded) ==
                    ids::wire::DecodeStatus::kOk &&
                relay_udp_uart_ &&
                (decoded.msg_type == ids::wire::WireMsgType::kArm ||
                 decoded.msg_type == ids::wire::WireMsgType::kRearm ||
                 decoded.msg_type == ids::wire::WireMsgType::kSafeStop ||
                 decoded.msg_type == ids::wire::WireMsgType::kHeartbeat ||
                 decoded.msg_type == ids::wire::WireMsgType::kCommandSample ||
                 decoded.msg_type == ids::wire::WireMsgType::kCanFrame)) {
                write_uart_cobs(buf.data(), static_cast<size_t>(n));
            }
        }
    }

    // 4. Flush any pending anti-replay challenge / session control TX
    ids::wire::WireFrame ctrl_wf{};
    if (engine.pop_control_tx(ctrl_wf)) {
        broadcast_wire_frame(ctrl_wf, engine.prepared_wire_key());
    }

    // 5. Accept non-blocking local IPC subscribers
    if (ipc_listen_fd_ >= 0) {
        while (true) {
            const int cfd = accept(ipc_listen_fd_, nullptr, nullptr);
            if (cfd < 0) {
                break;
            }
            set_nonblocking(cfd);
            ipc_clients_.push_back(cfd);
        }
    }
}

void EdgeTransports::broadcast_wire_frame(const ids::wire::WireFrame& frame,
                                          const std::array<uint8_t, ids::kHmacKeyBytes>& key) {
    std::array<uint8_t, ids::wire::kMaxWireFrameBytes> raw{};
    const size_t raw_len = ids::wire::encode_frame(frame, key, raw.data(), raw.size());
    if (raw_len == 0U) {
        return;
    }

    write_uart_cobs(raw.data(), raw_len);
    write_udp_raw(raw.data(), raw_len);
}

void EdgeTransports::broadcast_wire_frame(const ids::wire::WireFrame& frame,
                                          const ids::crypto::PreparedHmacKey& prepared_key) {
    std::array<uint8_t, ids::wire::kMaxWireFrameBytes> raw{};
    const size_t raw_len = ids::wire::encode_frame(frame, prepared_key, raw.data(), raw.size());
    if (raw_len == 0U) {
        return;
    }

    write_uart_cobs(raw.data(), raw_len);
    write_udp_raw(raw.data(), raw_len);
}

void EdgeTransports::broadcast_ipc_line(const std::string& line) {
    for (auto it = ipc_clients_.begin(); it != ipc_clients_.end();) {
        const ssize_t n = send(*it, line.data(), line.size(), MSG_NOSIGNAL);
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            close(*it);
            it = ipc_clients_.erase(it);
        } else {
            ++it;
        }
    }
}

} // namespace ids_edge
