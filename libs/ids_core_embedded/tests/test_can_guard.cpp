// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_embedded/can_guard.hpp"
#include "ids_embedded/ids_engine.hpp"
#include "ids_embedded/sha256_hmac.hpp"
#include "test_harness.hpp"

#include <cstring>

IDS_TEST(can_guard_allowlist_dlc_timing_and_flood) {
    ids::IdsConfig cfg{};
    cfg.can_max_rate_hz = 200U;
    ids::IdsEngine engine(cfg);
    engine.arm(1000000ULL);

    // Whitelist motor command ID 0x101 (DLC 8, min 10ms) and wheel encoder 0x201 (DLC 6, min 5ms)
    IDS_ASSERT_TRUE(engine.can_guard().add_rule(ids::CanRule{0x101U, 8U, false, 10000U, 0U}));
    IDS_ASSERT_TRUE(engine.can_guard().add_rule(ids::CanRule{0x201U, 6U, false, 5000U, 0U}));

    // 1. Valid frames pass
    engine.on_can_frame(ids::CanFrame{1010000ULL, 0x101U, 8U, false, false, {}}, 1010000ULL);
    engine.on_can_frame(ids::CanFrame{1025000ULL, 0x101U, 8U, false, false, {}}, 1025000ULL);
    engine.on_can_frame(ids::CanFrame{1030000ULL, 0x201U, 6U, false, false, {}}, 1030000ULL);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kMonitoring);

    // 2. Interleaved early frame (< 10ms) -> DEGRADED warning
    engine.on_can_frame(ids::CanFrame{1027000ULL, 0x101U, 8U, false, false, {}}, 1027000ULL);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kDegraded);

    // 3. DLC tampering -> SAFE_STOP
    engine.on_can_frame(ids::CanFrame{1050000ULL, 0x201U, 4U, false, false, {}}, 1050000ULL);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kSafeStop);

    // 4. Unauthorized CAN ID -> SAFE_STOP
    IDS_ASSERT_TRUE(engine.rearm(1100000ULL, true));
    engine.on_can_frame(ids::CanFrame{1110000ULL, 0x7DFU, 8U, false, false, {}}, 1110000ULL);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kSafeStop);

    // 5. CAN bus flood -> SAFE_STOP
    IDS_ASSERT_TRUE(engine.rearm(2000000ULL, true));
    for (uint32_t i = 0; i < 230U; ++i) {
        const uint64_t ts = 2000000ULL + (i * 1000ULL);
        engine.on_can_frame(ids::CanFrame{ts, 0x101U, 8U, false, false, {}}, ts);
    }
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kSafeStop);
}

IDS_TEST(can_e2e_bounds_timeout_and_csv) {
    ids::IdsConfig cfg{};
    ids::IdsEngine engine(cfg);
    engine.arm(1000000ULL);

    ids::CanRule motor_rule{};
    motor_rule.can_id = 0x101U;
    motor_rule.expected_dlc = 8U;
    motor_rule.min_period_us = 5000U;
    motor_rule.max_period_us = 30000U;
    motor_rule.check_e2e = true;
    motor_rule.counter_byte = 6U;
    motor_rule.crc_byte = 7U;
    motor_rule.check_i16_bounds = true;
    motor_rule.signal_byte = 0U;
    motor_rule.min_i16 = -1500;
    motor_rule.max_i16 = 1500;
    IDS_ASSERT_TRUE(engine.can_guard().add_rule(motor_rule));

    auto make_e2e = [](uint64_t ts, int16_t speed_mm, uint8_t ctr) {
        ids::CanFrame f{};
        f.timestamp_us = ts;
        f.can_id = 0x101U;
        f.dlc = 8U;
        const uint16_t raw = static_cast<uint16_t>(speed_mm);
        f.data[0] = static_cast<uint8_t>(raw & 0xFFU);
        f.data[1] = static_cast<uint8_t>((raw >> 8U) & 0xFFU);
        f.data[6] = ctr & 0x0FU;
        f.data[7] = ids::crypto::crc8_j1850(f.data.data(), 7U);
        return f;
    };

    // Valid E2E + bounds pass
    engine.on_can_frame(make_e2e(1010000ULL, 600, 1U), 1010000ULL);
    engine.on_can_frame(make_e2e(1025000ULL, 750, 2U), 1025000ULL);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kMonitoring);

    // 1. Frozen counter (replay same frame at valid dt) -> SAFE_STOP
    engine.on_can_frame(make_e2e(1040000ULL, 750, 2U), 1040000ULL);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kSafeStop);
    IDS_ASSERT_TRUE(engine.rearm(1045000ULL, true));

    // 2. Corrupted payload with bad CRC8 -> SAFE_STOP
    auto bad_crc = make_e2e(1060000ULL, 750, 3U);
    bad_crc.data[3] ^= 0xFFU;
    engine.on_can_frame(bad_crc, 1060000ULL);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kSafeStop);
    IDS_ASSERT_TRUE(engine.rearm(1070000ULL, true));

    // 3. Valid CRC8 & counter but physical scalar out of bounds (2500 > 1500) -> SAFE_STOP
    engine.on_can_frame(make_e2e(1090000ULL, 2500, 4U), 1090000ULL);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kSafeStop);
    IDS_ASSERT_TRUE(engine.rearm(1095000ULL, true));

    // 4. ECU silence timeout (dt > max_period_us = 30000us) -> SAFE_STOP
    engine.on_can_frame(make_e2e(1100000ULL, 300, 5U), 1100000ULL);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kMonitoring);
    engine.tick(1150000ULL);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kSafeStop);

    // 5. Shared rule loader + CSV parser
    ids::CanBusGuard csv_guard;
    ids::load_default_can_rules(csv_guard);
    IDS_ASSERT_EQ(ids::load_can_rules_csv("0x401:8:2000:50000,0x402:4", csv_guard), 2U);
}

int main() { return ids::test::run_all(); }
