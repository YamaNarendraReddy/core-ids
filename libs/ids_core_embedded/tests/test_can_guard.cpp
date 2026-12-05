#include "ids_embedded/can_guard.hpp"
#include "ids_embedded/ids_engine.hpp"
#include "test_harness.hpp"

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

int main() { return ids::test::run_all(); }
