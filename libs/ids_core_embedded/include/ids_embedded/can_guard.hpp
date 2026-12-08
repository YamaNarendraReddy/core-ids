// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef IDS_EMBEDDED_CAN_GUARD_HPP
#define IDS_EMBEDDED_CAN_GUARD_HPP

#include "ids_embedded/ring_buffer.hpp"
#include "ids_embedded/types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

#ifndef IDS_CAN_MAX_RULES
#if defined(ESP_PLATFORM) || defined(ARDUINO)
#define IDS_CAN_MAX_RULES 16U
#else
#define IDS_CAN_MAX_RULES 32U
#endif
#endif

namespace ids {

struct CanRule {
    uint32_t can_id{0U};
    uint8_t expected_dlc{8U};
    bool extended_id{false};
    uint32_t min_period_us{0U}; // 0 = no min-period limit
    uint32_t max_period_us{0U}; // 0 = no max-period timeout
    bool check_e2e{false};      // Verify alive counter (low nibble) + CRC-8 J1850
    uint8_t counter_byte{6U};
    uint8_t crc_byte{7U};
    bool check_i16_bounds{false}; // Verify LE int16 payload scalar at bytes[signal_byte..signal_byte+1]
    uint8_t signal_byte{0U};
    int16_t min_i16{0};
    int16_t max_i16{0};
};

class CanBusGuard {
public:
    static constexpr size_t kMaxRules = static_cast<size_t>(IDS_CAN_MAX_RULES);

    void reset() noexcept;
    [[nodiscard]] bool add_rule(const CanRule& rule) noexcept;

    // Evaluates incoming CAN frame; populates out_event if anomalous.
    [[nodiscard]] bool evaluate(const CanFrame& frame,
                                uint32_t max_bus_rate_hz,
                                DetectionEvent& out_event) noexcept;

    // Checks max_period_us watchdogs for previously seen periodic CAN IDs.
    [[nodiscard]] bool check_timeouts(uint64_t now_us, DetectionEvent& out_event) noexcept;

    [[nodiscard]] uint32_t bus_rate_hz(uint64_t now_us) noexcept {
        return bus_rate_.rate_hz(now_us);
    }

private:
    struct RuleSlot {
        CanRule rule{};
        uint64_t last_seen_us{0U};
        uint8_t last_e2e_counter{0U};
        bool seen{false};
        bool has_e2e_counter{false};
        bool timed_out{false};
        bool active{false};
    };

    std::array<RuleSlot, kMaxRules> rules_{};
    size_t rule_count_{0U};
    RateWindowTracker<64U> bus_rate_{};
};

// Populates canonical shared CAN allowlist rules (0x101, 0x201, 0x301, 0x180).
void load_default_can_rules(CanBusGuard& guard) noexcept;

// Parses comma-separated "0xID:dlc[:min_us[:max_us]],..." into guard (returns count added).
size_t load_can_rules_csv(const char* csv, CanBusGuard& guard) noexcept;

} // namespace ids

#endif // IDS_EMBEDDED_CAN_GUARD_HPP
