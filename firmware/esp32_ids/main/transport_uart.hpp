// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef ESP32_IDS_TRANSPORT_UART_HPP
#define ESP32_IDS_TRANSPORT_UART_HPP

#include "ids_embedded/ids_engine.hpp"
#include "ids_embedded/wire_protocol.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace ids_fw {

class UartTransport {
public:
    bool init() noexcept;
    void poll(ids::IdsEngine& engine, uint64_t now_us) noexcept;
    void send_wire_frame(const ids::wire::WireFrame& frame,
                         const ids::crypto::PreparedHmacKey& prepared_key) noexcept;

private:
    void handle_raw_packet(const uint8_t* raw,
                           size_t len,
                           ids::IdsEngine& engine,
                           uint64_t now_us) noexcept;

    bool ready_{false};
    ids::wire::CobsStreamDecoder<> binary_decoder_{};
    std::array<char, 384> ascii_line_{};
    size_t ascii_len_{0U};
};

} // namespace ids_fw

#endif // ESP32_IDS_TRANSPORT_UART_HPP
