// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef ESP32_IDS_TRANSPORT_CAN_HPP
#define ESP32_IDS_TRANSPORT_CAN_HPP

#include "ids_embedded/ids_engine.hpp"

#include <cstdint>

namespace ids_fw {

class CanTransport {
public:
    bool init(ids::IdsEngine& engine) noexcept;
    void poll(ids::IdsEngine& engine, uint64_t now_us) noexcept;
    void publish_alert(const ids::DetectionEvent& ev, uint64_t now_us) noexcept;

private:
    bool ready_{false};
    uint64_t last_alert_tx_us_{0U};
    uint32_t last_rx_missed_{0U};
    uint32_t last_rx_overrun_{0U};
    bool bus_off_reported_{false};
};

} // namespace ids_fw

#endif // ESP32_IDS_TRANSPORT_CAN_HPP
