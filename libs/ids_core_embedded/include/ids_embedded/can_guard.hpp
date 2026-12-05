#ifndef IDS_EMBEDDED_CAN_GUARD_HPP
#define IDS_EMBEDDED_CAN_GUARD_HPP

#include "ids_embedded/ring_buffer.hpp"
#include "ids_embedded/types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace ids {

struct CanRule {
    uint32_t can_id{0U};
    uint8_t expected_dlc{8U};
    bool extended_id{false};
    uint32_t min_period_us{0U}; // 0 = no min-period limit
    uint32_t max_period_us{0U}; // 0 = no max-period timeout
};

class CanBusGuard {
public:
    static constexpr size_t kMaxRules = 32U;

    void reset() noexcept;
    [[nodiscard]] bool add_rule(const CanRule& rule) noexcept;

    // Evaluates incoming CAN frame; populates out_event if anomalous.
    [[nodiscard]] bool evaluate(const CanFrame& frame,
                                uint32_t max_bus_rate_hz,
                                DetectionEvent& out_event) noexcept;

    [[nodiscard]] uint32_t bus_rate_hz(uint64_t now_us) noexcept {
        return bus_rate_.rate_hz(now_us);
    }

private:
    struct RuleSlot {
        CanRule rule{};
        uint64_t last_seen_us{0U};
        bool seen{false};
        bool active{false};
    };

    std::array<RuleSlot, kMaxRules> rules_{};
    size_t rule_count_{0U};
    RateWindowTracker<256U> bus_rate_{};
};

} // namespace ids

#endif // IDS_EMBEDDED_CAN_GUARD_HPP
