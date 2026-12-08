// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef IDS_EDGE_TRANSPORTS_HPP
#define IDS_EDGE_TRANSPORTS_HPP

#include "ids_embedded/ids_engine.hpp"
#include "ids_embedded/wire_protocol.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace ids_edge {

class EdgeTransports {
public:
    EdgeTransports() noexcept = default;
    ~EdgeTransports() noexcept;

    EdgeTransports(const EdgeTransports&) = delete;
    EdgeTransports& operator=(const EdgeTransports&) = delete;

    [[nodiscard]] bool open_uart(const std::string& device, int baud = 115200);
    [[nodiscard]] bool open_can(const std::string& iface_name);
    [[nodiscard]] bool open_udp(uint16_t rx_port, const std::string& tx_ip, uint16_t tx_port);
    [[nodiscard]] bool open_unix_ipc(const std::string& sock_path);
    void set_relay_mode(bool enabled) noexcept { relay_udp_uart_ = enabled; }

    void poll_all(ids::IdsEngine& engine, uint64_t now_us);
    void broadcast_wire_frame(const ids::wire::WireFrame& frame,
                              const std::array<uint8_t, ids::kHmacKeyBytes>& key);
    void broadcast_wire_frame(const ids::wire::WireFrame& frame,
                              const ids::crypto::PreparedHmacKey& prepared_key);
    void broadcast_ipc_line(const std::string& line);

    [[nodiscard]] bool can_open() const noexcept { return can_fd_ >= 0; }
    [[nodiscard]] bool uart_open() const noexcept { return uart_fd_ >= 0; }
    [[nodiscard]] bool udp_open() const noexcept { return udp_fd_ >= 0; }

private:
    void write_uart_cobs(const uint8_t* raw, size_t raw_len) const noexcept;
    void write_udp_raw(const uint8_t* raw, size_t raw_len) const noexcept;
    void handle_uart_raw(const uint8_t* raw,
                         size_t raw_len,
                         ids::IdsEngine& engine,
                         uint64_t now_us);

    int uart_fd_{-1};
    int can_fd_{-1};
    int udp_fd_{-1};
    int ipc_listen_fd_{-1};
    bool relay_udp_uart_{false};
    std::vector<int> ipc_clients_{};
    std::string ipc_path_{};
    std::string udp_tx_ip_{};
    uint16_t udp_tx_port_{0U};
    ids::wire::CobsStreamDecoder<> uart_rx_decoder_{};
    std::array<char, 384> uart_ascii_line_{};
    size_t uart_ascii_len_{0U};
};

} // namespace ids_edge

#endif // IDS_EDGE_TRANSPORTS_HPP
