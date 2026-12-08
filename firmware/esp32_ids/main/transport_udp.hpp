// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef ESP32_IDS_TRANSPORT_UDP_HPP
#define ESP32_IDS_TRANSPORT_UDP_HPP

#include "ids_embedded/ids_engine.hpp"
#include "ids_embedded/wire_protocol.hpp"

#include <array>
#include <cstdint>

namespace ids_fw {

class UdpTransport {
public:
    bool init() noexcept;
    void poll(ids::IdsEngine& engine, uint64_t now_us) noexcept;
    void send_wire_frame(const ids::wire::WireFrame& frame,
                         const ids::crypto::PreparedHmacKey& prepared_key) noexcept;

private:
    int sock_fd_{-1};
    bool ready_{false};
};

} // namespace ids_fw

#endif // ESP32_IDS_TRANSPORT_UDP_HPP
