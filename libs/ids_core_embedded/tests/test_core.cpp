// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_embedded/ids_engine.hpp"
#include "ids_embedded/wire_protocol.hpp"
#include "test_harness.hpp"

#include <array>
#include <atomic>
#include <cstdlib>
#include <new>
#include <vector>

// Global operator new hook to prove zero heap allocations during steady-state IDS operation.
namespace {
std::atomic<bool> g_track_alloc{false};
std::atomic<size_t> g_alloc_count{0};
} // namespace

void* operator new(std::size_t sz) {
    if (g_track_alloc.load(std::memory_order_relaxed)) {
        g_alloc_count.fetch_add(1U, std::memory_order_relaxed);
    }
    void* p = std::malloc(sz == 0 ? 1 : sz);
    if (!p) {
        std::abort();
    }
    return p;
}

void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }

IDS_TEST(zero_heap_hot_path_and_spsc_queue) {
    ids::LockFreeSpscQueue<ids::TelemetryCommand, 16> q;
    for (uint32_t i = 0; i < 10; ++i) {
        ids::TelemetryCommand c{};
        c.timestamp_us = i * 1000ULL;
        c.linear_x = 0.4F;
        IDS_ASSERT_TRUE(q.push(c));
    }
    ids::TelemetryCommand out{};
    size_t popped = 0;
    while (q.pop(out)) {
        ++popped;
    }
    IDS_ASSERT_EQ(popped, 10U);

    ids::IdsConfig cfg{};
    ids::IdsEngine engine(cfg);
    uint64_t t = 1000000ULL;
    engine.arm(t);

    std::array<float, 360> scan{};
    scan.fill(5.0F);

    g_alloc_count.store(0U);
    g_track_alloc.store(true);

    for (int step = 0; step < 50; ++step) {
        t += 50000ULL;
        ids::TelemetryCommand cmd{t, 0.4F, 0.0F, 0.0F, 0.0F, 0.0F, 0.2F};
        ids::OdometrySample odom{t, 0.39F, 0.0F, 0.0F, 0.19F};
        ids::ImuSample imu{t, 0.01F, 0.01F, 0.19F, 0.0F, 0.0F, 9.81F, 0.01F, 0.01F};
        engine.on_command(cmd, t);
        engine.on_odometry(odom, t);
        engine.on_imu(imu, t);
        engine.on_scan_ranges(scan.data(), scan.size(), 0.1F, 12.0F, t);
        engine.tick(t);
    }

    g_track_alloc.store(false);
    IDS_ASSERT_EQ(g_alloc_count.load(), 0U);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kMonitoring);
    IDS_ASSERT_TRUE(engine.sto_allow_actuators());
}

IDS_TEST(step_acceleration_does_not_false_positive_kalman) {
    ids::IdsConfig cfg{};
    cfg.actuator_tau_sec = 0.20F;
    ids::IdsEngine engine(cfg);
    uint64_t t = 1000000ULL;
    engine.arm(t);

    // Robot starts at 0 and receives a legitimate step command 0.8 m/s while accelerating physically
    float v = 0.0F;
    for (int i = 0; i < 40; ++i) {
        t += 50000ULL; // 50ms
        const float dt = 0.05F;
        const float alpha = std::exp(-dt / 0.20F);
        v = alpha * v + (1.0F - alpha) * 0.8F;
        engine.on_command(ids::TelemetryCommand{t, 0.8F, 0.0F, 0.0F, 0.0F, 0.0F, 0.0F}, t);
        engine.on_odometry(ids::OdometrySample{t, v, 0.0F, 0.0F, 0.0F}, t);
        engine.on_imu(ids::ImuSample{t, 0.0F, 0.0F, 0.0F, 0.0F, 0.0F, 9.81F, 0.0F, 0.0F}, t);
        engine.tick(t);
    }
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kMonitoring);
    IDS_ASSERT_EQ(engine.snapshot(t).total_alerts, 0ULL);
}

IDS_TEST(detects_stealth_kalman_chi2_and_cusum_drift) {
    ids::IdsConfig cfg{};
    cfg.cusum_slack = 0.10F;
    cfg.cusum_threshold = 0.80F;
    ids::IdsEngine engine(cfg);
    uint64_t t = 1000000ULL;
    engine.arm(t);

    // Warm up normal cruise
    for (int i = 0; i < 15; ++i) {
        t += 50000ULL;
        engine.on_command(ids::TelemetryCommand{t, 0.6F, 0.0F, 0.0F, 0.0F, 0.0F, 0.0F}, t);
        engine.on_odometry(ids::OdometrySample{t, 0.6F, 0.0F, 0.0F, 0.0F}, t);
        engine.on_imu(ids::ImuSample{t, 0.0F, 0.0F, 0.0F, 0.0F, 0.0F, 9.81F, 0.0F, 0.0F}, t);
        engine.tick(t);
    }
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kMonitoring);

    // Inject persistent subtle bias (-0.28 m/s under-reporting / wind drag) to trigger CUSUM DEGRADED
    for (int i = 0; i < 12; ++i) {
        t += 50000ULL;
        engine.on_command(ids::TelemetryCommand{t, 0.6F, 0.0F, 0.0F, 0.0F, 0.0F, 0.0F}, t);
        engine.on_odometry(ids::OdometrySample{t, 0.32F, 0.0F, 0.0F, 0.0F}, t);
        engine.tick(t);
    }
    IDS_ASSERT_TRUE(engine.state() == ids::IdsState::kDegraded ||
                    engine.state() == ids::IdsState::kSafeStop);

    // Now inject severe spoof/hijack mismatch -> SAFE_STOP + STO locked false
    for (int i = 0; i < 5; ++i) {
        t += 50000ULL;
        engine.on_command(ids::TelemetryCommand{t, 0.9F, 0.0F, 0.0F, 0.0F, 0.0F, 0.5F}, t);
        engine.on_odometry(ids::OdometrySample{t, -0.9F, 0.0F, 0.0F, -1.5F}, t);
        engine.on_imu(ids::ImuSample{t, 0.0F, 0.0F, 0.5F, 0.0F, 0.0F, 9.81F, 0.0F, 0.0F}, t);
        engine.tick(t);
    }
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kSafeStop);
    IDS_ASSERT_FALSE(engine.sto_allow_actuators());

    // Safety Gate multiplexer must output zero velocity regardless of incoming raw command
    const auto safe_cmd = engine.filter_actuator_command(ids::TelemetryCommand{t, 0.9F, 0.0F, 0.0F, 0.0F, 0.0F, 1.0F});
    IDS_ASSERT_NEAR(safe_cmd.linear_x, 0.0F, 1e-6);
    IDS_ASSERT_NEAR(safe_cmd.angular_z, 0.0F, 1e-6);
}

IDS_TEST(detects_dos_rogue_bounds_uav_tilt_and_watchdog) {
    ids::IdsConfig cfg{};
    cfg.platform = ids::PlatformKind::kUav;
    cfg.dos_rate_hz = 100U;
    cfg.max_tilt_rad = 0.55F;
    cfg.require_heartbeat = true;
    cfg.heartbeat_timeout_us = 200000ULL;
    ids::IdsEngine engine(cfg);
    uint64_t t = 1000000ULL;
    engine.arm(t);

    // 1. UAV tilt breach
    engine.on_imu(ids::ImuSample{t + 10000ULL, 0.1F, 0.1F, 0.0F, 0.0F, 0.0F, 9.81F, 0.80F, 0.0F}, t + 10000ULL);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kSafeStop);
    IDS_ASSERT_TRUE(engine.rearm(t + 20000ULL, true));

    // 2. DoS flood (> 100 Hz)
    t += 30000ULL;
    for (uint32_t i = 0; i < 120U; ++i) {
        t += 1000ULL; // 1000 Hz
        engine.on_command(ids::TelemetryCommand{t, 0.2F, 0.0F, 0.0F, 0.0F, 0.0F, 0.0F}, t);
    }
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kSafeStop);
    IDS_ASSERT_TRUE(engine.rearm(t + 10000ULL, true));

    // 3. Watchdog heartbeat timeout -> SAFE_STOP
    t += 500000ULL;
    engine.tick(t);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kSafeStop);
    IDS_ASSERT_FALSE(engine.sto_allow_actuators());
}

IDS_TEST(lidar_doorway_vs_spoof_and_blinding) {
    ids::IdsConfig cfg{};
    ids::IdsEngine engine(cfg);
    uint64_t t = 1000000ULL;
    engine.arm(t);

    std::array<float, 360> scan{};
    scan.fill(5.0F);
    engine.on_odometry(ids::OdometrySample{t, 0.5F, 0.0F, 0.0F, 0.2F}, t);
    engine.on_scan_ranges(scan.data(), scan.size(), 0.1F, 12.0F, t);

    // Normal doorway edge (~8% rays change) -> NO false alert
    t += 100000ULL;
    for (size_t i = 0; i < 28U; ++i) {
        scan[i] = 9.5F;
    }
    engine.on_scan_ranges(scan.data(), scan.size(), 0.1F, 12.0F, t);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kMonitoring);

    // Fake wall attack (80% rays jump from 5m/9.5m to 0.25m instantaneously) -> SENSOR_SPOOF
    t += 100000ULL;
    scan.fill(0.25F);
    engine.on_scan_ranges(scan.data(), scan.size(), 0.1F, 12.0F, t);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kSafeStop);
}

IDS_TEST(semantic_mismatch_and_sto_fault_lock) {
    ids::IdsConfig cfg{};
    cfg.kalman_chi2_threshold = 200.0F; // Isolate semantic check from chi2 trigger
    ids::IdsEngine engine(cfg);
    uint64_t t = 1000000ULL;
    engine.arm(t);

    // Normal cruise first
    for (int i = 0; i < 6; ++i) {
        t += 50000ULL;
        engine.on_command(ids::TelemetryCommand{t, 0.7F, 0.0F, 0.0F, 0.0F, 0.0F, 0.0F}, t);
        engine.on_odometry(ids::OdometrySample{t, 0.7F, 0.0F, 0.0F, 0.0F}, t);
        engine.tick(t);
    }
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kMonitoring);

    // Command forward (+0.7 m/s) while vehicle drives backward (-0.5 m/s) -> SEMANTIC_MISMATCH
    for (int i = 0; i < 3; ++i) {
        t += 50000ULL;
        engine.on_command(ids::TelemetryCommand{t, 0.7F, 0.0F, 0.0F, 0.0F, 0.0F, 0.0F}, t);
        engine.on_odometry(ids::OdometrySample{t, -0.5F, 0.0F, 0.0F, 0.0F}, t);
        engine.tick(t);
    }
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kSafeStop);
    IDS_ASSERT_TRUE(engine.rearm(t + 10000ULL, true));

    // Hardware STO pin weld/short check: 1 glitch is tolerated, 2 consecutive mismatches latch FAULT_LOCK
    t += 20000ULL;
    engine.report_sto_feedback(true, false, t);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kMonitoring);
    t += 10000ULL;
    engine.report_sto_feedback(true, false, t);
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kFaultLock);
    IDS_ASSERT_FALSE(engine.sto_allow_actuators());

    // Software REARM must NOT clear a latched hardware fault
    IDS_ASSERT_FALSE(engine.rearm(t + 10000ULL, true));
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kFaultLock);

    // Explicit hardware recovery + rearm restores MONITORING
    IDS_ASSERT_TRUE(engine.clear_hardware_fault(t + 20000ULL, true));
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kSafeStop);
    IDS_ASSERT_TRUE(engine.rearm(t + 30000ULL, true));
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kMonitoring);
}

IDS_TEST(rate_tracker_compact_bucket_high_rate) {
    ids::RateWindowTracker<64U> tracker;
    uint64_t t = 1000000ULL;
    for (uint32_t i = 0U; i < 1200U; ++i) {
        t += 500ULL; // 2000 Hz for 0.6s -> exact 1200 in window
        tracker.record(t);
    }
    IDS_ASSERT_EQ(tracker.rate_hz(t), 1200U);
    // Advance full 1s window cleanly -> count drops to 0
    IDS_ASSERT_EQ(tracker.rate_hz(t + 1050000ULL), 0U);
}

IDS_TEST(rearm_rejected_when_key_not_provisioned) {
    ids::IdsConfig cfg{};
    ids::IdsEngine engine(cfg);
    engine.arm(1000ULL);
    engine.trigger_estop(2000ULL, "operator stop");
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kSafeStop);

    // A strict-key provisioning failure latches the engine: a default-key
    // (or any) REARM frame must not restore actuators.
    engine.set_key_provisioned(false);
    IDS_ASSERT_FALSE(engine.rearm(3000ULL, true));
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kSafeStop);

    // Provisioning a real key allows recovery.
    engine.set_key_provisioned(true);
    IDS_ASSERT_TRUE(engine.rearm(4000ULL, true));
    IDS_ASSERT_EQ(engine.state(), ids::IdsState::kMonitoring);
}

IDS_TEST(bad_hmac_is_rate_limited_not_immediate_estop) {
    std::array<uint8_t, ids::kHmacKeyBytes> tx_key{};
    tx_key.fill(0x11U);
    ids::IdsConfig rx_cfg{};
    std::array<uint8_t, ids::kHmacKeyBytes> rx_key{};
    rx_key.fill(0x22U);
    rx_cfg.apply_master_key(rx_key);
    rx_cfg.wire_auth_fail_threshold = 4U;

    ids::IdsEngine rx(rx_cfg);
    rx.arm(1000000ULL);
    IDS_ASSERT_EQ(rx.state(), ids::IdsState::kMonitoring);

    ids::wire::WireFrame wf{};
    wf.msg_type = ids::wire::WireMsgType::kHeartbeat;
    wf.node_id = 0x10U;
    wf.seq_num = 1U;
    wf.timestamp_us = 1000000ULL;
    std::array<uint8_t, ids::wire::kMaxWireFrameBytes> raw{};
    const size_t raw_len = ids::wire::encode_frame(wf, tx_key, raw.data(), raw.size());
    IDS_ASSERT_TRUE(raw_len > 0U);

    // One forged frame must not stop the system.
    IDS_ASSERT_EQ(rx.ingest_wire_frame(raw.data(), raw_len, 1000000ULL),
                  ids::wire::DecodeStatus::kBadHmac);
    IDS_ASSERT_EQ(rx.state(), ids::IdsState::kMonitoring);
    IDS_ASSERT_EQ(rx.snapshot(1000000ULL).total_wire_rejected, 1ULL);

    // Crossing the threshold does.
    for (uint32_t i = 0U; i < 4U; ++i) {
        IDS_ASSERT_EQ(rx.ingest_wire_frame(raw.data(), raw_len, 1000001ULL + i),
                      ids::wire::DecodeStatus::kBadHmac);
    }
    IDS_ASSERT_EQ(rx.state(), ids::IdsState::kSafeStop);
}

int main() { return ids::test::run_all(); }
