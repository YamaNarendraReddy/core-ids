// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_embedded/can_guard.hpp"
#include "ids_embedded/sha256_hmac.hpp"

#include <cstdio>
#include <cstdlib>

namespace ids {

namespace {

uint8_t compute_frame_e2e_crc(const CanFrame& frame, uint8_t crc_byte) noexcept {
    uint8_t buf[8]{};
    size_t len = 0U;
    const uint8_t dlc = (frame.dlc <= 8U) ? frame.dlc : 8U;
    for (uint8_t i = 0U; i < dlc; ++i) {
        if (i != crc_byte) {
            buf[len++] = frame.data[i];
        }
    }
    return crypto::crc8_j1850(buf, len);
}

} // namespace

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
    RuleSlot slot{};
    slot.rule = rule;
    slot.active = true;
    rules_[rule_count_] = slot;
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

    // If rules are configured, enforce strict allowlist + DLC + E2E + bounds + timing invariants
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

        matched->timed_out = false;

        if (matched->rule.check_e2e && matched->rule.crc_byte < frame.dlc &&
            matched->rule.counter_byte < frame.dlc) {
            const uint8_t expected_crc = compute_frame_e2e_crc(frame, matched->rule.crc_byte);
            const uint8_t actual_crc = frame.data[matched->rule.crc_byte];
            const uint8_t ctr = static_cast<uint8_t>(frame.data[matched->rule.counter_byte] & 0x0FU);
            const uint8_t prev_ctr = matched->last_e2e_counter;
            const uint8_t delta = static_cast<uint8_t>((ctr - prev_ctr) & 0x0FU);
            const bool ctr_ok = !matched->has_e2e_counter || (delta >= 1U && delta <= 3U);
            if (actual_crc != expected_crc || !ctr_ok) {
                out_event = DetectionEvent{};
                out_event.timestamp_us = frame.timestamp_us;
                out_event.attack_type = AttackType::kSemanticMismatch;
                out_event.tier = DetectionTier::kTier0NetworkBus;
                out_event.severity = Severity::kCritical;
                out_event.confidence = 0.97F;
                out_event.metric_value = static_cast<float>(ctr);
                out_event.threshold = static_cast<float>(expected_crc);
                copy_cstr(out_event.source.data(), out_event.source.size(), "can_bus");
                std::snprintf(out_event.detail.data(),
                              out_event.detail.size(),
                              "CAN ID 0x%X E2E %s fail (crc=0x%02X/0x%02X ctr=%u)",
                              static_cast<unsigned int>(frame.can_id),
                              (actual_crc != expected_crc) ? "CRC8" : "counter",
                              static_cast<unsigned int>(actual_crc),
                              static_cast<unsigned int>(expected_crc),
                              static_cast<unsigned int>(ctr));
                return true;
            }
            matched->last_e2e_counter = ctr;
            matched->has_e2e_counter = true;
        }

        if (matched->rule.check_i16_bounds &&
            (static_cast<size_t>(matched->rule.signal_byte) + 1U) < frame.dlc) {
            const uint16_t raw_u16 =
                static_cast<uint16_t>(frame.data[matched->rule.signal_byte]) |
                static_cast<uint16_t>(static_cast<uint16_t>(frame.data[matched->rule.signal_byte + 1U]) << 8U);
            const int16_t val = static_cast<int16_t>(raw_u16);
            if (val < matched->rule.min_i16 || val > matched->rule.max_i16) {
                out_event = DetectionEvent{};
                out_event.timestamp_us = frame.timestamp_us;
                out_event.attack_type = AttackType::kRogueBounds;
                out_event.tier = DetectionTier::kTier0NetworkBus;
                out_event.severity = Severity::kCritical;
                out_event.confidence = 0.98F;
                out_event.metric_value = static_cast<float>(val);
                out_event.threshold = static_cast<float>(
                    (val < matched->rule.min_i16) ? matched->rule.min_i16 : matched->rule.max_i16);
                copy_cstr(out_event.source.data(), out_event.source.size(), "can_bus");
                std::snprintf(out_event.detail.data(),
                              out_event.detail.size(),
                              "CAN ID 0x%X payload %d outside [%d, %d]",
                              static_cast<unsigned int>(frame.can_id),
                              static_cast<int>(val),
                              static_cast<int>(matched->rule.min_i16),
                              static_cast<int>(matched->rule.max_i16));
                return true;
            }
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

bool CanBusGuard::check_timeouts(uint64_t now_us, DetectionEvent& out_event) noexcept {
    for (size_t i = 0U; i < rule_count_; ++i) {
        RuleSlot& slot = rules_[i];
        if (!slot.active || !slot.seen || slot.timed_out || slot.rule.max_period_us == 0U) {
            continue;
        }
        if (now_us > slot.last_seen_us) {
            const uint64_t silent_us = now_us - slot.last_seen_us;
            if (silent_us > slot.rule.max_period_us) {
                slot.timed_out = true;
                out_event = DetectionEvent{};
                out_event.timestamp_us = now_us;
                out_event.attack_type = AttackType::kCanTimingAnomaly;
                out_event.tier = DetectionTier::kTier0NetworkBus;
                out_event.severity = Severity::kCritical;
                out_event.confidence = 0.95F;
                out_event.metric_value = static_cast<float>(silent_us);
                out_event.threshold = static_cast<float>(slot.rule.max_period_us);
                copy_cstr(out_event.source.data(), out_event.source.size(), "can_bus");
                std::snprintf(out_event.detail.data(),
                              out_event.detail.size(),
                              "CAN ID 0x%X silent timeout: %llu us > %u us",
                              static_cast<unsigned int>(slot.rule.can_id),
                              static_cast<unsigned long long>(silent_us),
                              static_cast<unsigned int>(slot.rule.max_period_us));
                return true;
            }
        }
    }
    return false;
}

void load_default_can_rules(CanBusGuard& guard) noexcept {
    // 0x101 motion cmd (5ms..0), 0x201 odom (5ms..0), 0x301 IMU (2ms..0), 0x180 IDS alert TX
    (void)guard.add_rule(CanRule{0x101U, 8U, false, 5000U, 0U});
    (void)guard.add_rule(CanRule{0x201U, 8U, false, 5000U, 0U});
    (void)guard.add_rule(CanRule{0x301U, 8U, false, 2000U, 0U});
    (void)guard.add_rule(CanRule{0x180U, 8U, false, 0U, 0U});
}

size_t load_can_rules_csv(const char* csv, CanBusGuard& guard) noexcept {
    if (csv == nullptr || *csv == '\0') {
        return 0U;
    }
    size_t added = 0U;
    const char* p = csv;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == ',') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        char* end_ptr = nullptr;
        const unsigned long id = std::strtoul(p, &end_ptr, 0);
        if (end_ptr == p) {
            break;
        }
        CanRule r{};
        r.can_id = static_cast<uint32_t>(id);
        r.extended_id = (r.can_id > 0x7FFU);
        p = end_ptr;
        if (*p == ':') {
            ++p;
            r.expected_dlc = static_cast<uint8_t>(std::strtoul(p, &end_ptr, 10));
            p = end_ptr;
        }
        if (*p == ':') {
            ++p;
            r.min_period_us = static_cast<uint32_t>(std::strtoul(p, &end_ptr, 10));
            p = end_ptr;
        }
        if (*p == ':') {
            ++p;
            r.max_period_us = static_cast<uint32_t>(std::strtoul(p, &end_ptr, 10));
            p = end_ptr;
        }
        if (guard.add_rule(r)) {
            ++added;
        }
        while (*p != '\0' && *p != ',') {
            ++p;
        }
    }
    return added;
}

} // namespace ids
