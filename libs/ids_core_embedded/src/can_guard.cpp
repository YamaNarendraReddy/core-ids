#include "ids_embedded/can_guard.hpp"

#include <cstdio>

namespace ids {

void CanBusGuard::reset() noexcept {
    for (auto& slot : rules_) {
        slot = RuleSlot{};
    }
    rule_count_ = 0U;
    bus_rate_.reset();
}

bool CanBusGuard::add_rule(const CanRule& rule) noexcept {
    for (size_t i = 0U; i < rule_count_; ++i) {
        if (rules_[i].active && rules_[i].rule.can_id == rule.can_id &&
            rules_[i].rule.extended_id == rule.extended_id) {
            rules_[i].rule = rule;
            return true;
        }
    }
    if (rule_count_ >= kMaxRules) {
        return false;
    }
    rules_[rule_count_] = RuleSlot{rule, 0U, false, true};
    ++rule_count_;
    return true;
}

bool CanBusGuard::evaluate(const CanFrame& frame,
                           uint32_t max_bus_rate_hz,
                           DetectionEvent& out_event) noexcept {
    bus_rate_.record(frame.timestamp_us);
    const uint32_t rate = bus_rate_.rate_hz(frame.timestamp_us);

    if (rate > max_bus_rate_hz) {
        out_event = DetectionEvent{};
        out_event.timestamp_us = frame.timestamp_us;
        out_event.attack_type = AttackType::kCanFlood;
        out_event.tier = DetectionTier::kTier0NetworkBus;
        out_event.severity = Severity::kCritical;
        out_event.confidence = 0.96F;
        out_event.metric_value = static_cast<float>(rate);
        out_event.threshold = static_cast<float>(max_bus_rate_hz);
        copy_cstr(out_event.source.data(), out_event.source.size(), "can_bus");
        std::snprintf(out_event.detail.data(),
                      out_event.detail.size(),
                      "CAN bus flood: %u frames/s > %u",
                      static_cast<unsigned int>(rate),
                      static_cast<unsigned int>(max_bus_rate_hz));
        return true;
    }

    // If rules are configured, enforce strict allowlist + DLC + timing invariants
    if (rule_count_ > 0U) {
        RuleSlot* matched = nullptr;
        for (size_t i = 0U; i < rule_count_; ++i) {
            if (rules_[i].active && rules_[i].rule.can_id == frame.can_id &&
                rules_[i].rule.extended_id == frame.extended_id) {
                matched = &rules_[i];
                break;
            }
        }
        if (matched == nullptr) {
            out_event = DetectionEvent{};
            out_event.timestamp_us = frame.timestamp_us;
            out_event.attack_type = AttackType::kCanUnauthorizedId;
            out_event.tier = DetectionTier::kTier0NetworkBus;
            out_event.severity = Severity::kCritical;
            out_event.confidence = 0.99F;
            out_event.metric_value = static_cast<float>(frame.can_id);
            out_event.threshold = 0.0F;
            copy_cstr(out_event.source.data(), out_event.source.size(), "can_bus");
            std::snprintf(out_event.detail.data(),
                          out_event.detail.size(),
                          "Unauthorized CAN ID 0x%X",
                          static_cast<unsigned int>(frame.can_id));
            return true;
        }
        if (frame.dlc != matched->rule.expected_dlc) {
            out_event = DetectionEvent{};
            out_event.timestamp_us = frame.timestamp_us;
            out_event.attack_type = AttackType::kCanDlcMismatch;
            out_event.tier = DetectionTier::kTier0NetworkBus;
            out_event.severity = Severity::kCritical;
            out_event.confidence = 0.95F;
            out_event.metric_value = static_cast<float>(frame.dlc);
            out_event.threshold = static_cast<float>(matched->rule.expected_dlc);
            copy_cstr(out_event.source.data(), out_event.source.size(), "can_bus");
            std::snprintf(out_event.detail.data(),
                          out_event.detail.size(),
                          "CAN ID 0x%X DLC mismatch: got %u expected %u",
                          static_cast<unsigned int>(frame.can_id),
                          static_cast<unsigned int>(frame.dlc),
                          static_cast<unsigned int>(matched->rule.expected_dlc));
            return true;
        }
        if (matched->seen && matched->rule.min_period_us > 0U &&
            frame.timestamp_us >= matched->last_seen_us) {
            const uint64_t delta = frame.timestamp_us - matched->last_seen_us;
            if (delta < matched->rule.min_period_us) {
                matched->last_seen_us = frame.timestamp_us;
                out_event = DetectionEvent{};
                out_event.timestamp_us = frame.timestamp_us;
                out_event.attack_type = AttackType::kCanTimingAnomaly;
                out_event.tier = DetectionTier::kTier0NetworkBus;
                out_event.severity = Severity::kWarning;
                out_event.confidence = 0.85F;
                out_event.metric_value = static_cast<float>(delta);
                out_event.threshold = static_cast<float>(matched->rule.min_period_us);
                copy_cstr(out_event.source.data(), out_event.source.size(), "can_bus");
                std::snprintf(out_event.detail.data(),
                              out_event.detail.size(),
                              "CAN ID 0x%X injected early: dt=%llu us",
                              static_cast<unsigned int>(frame.can_id),
                              static_cast<unsigned long long>(delta));
                return true;
            }
        }
        matched->last_seen_us = frame.timestamp_us;
        matched->seen = true;
    }

    return false;
}

} // namespace ids
