#include "ids_embedded/ids_engine.hpp"
#include "test_harness.hpp"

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

int main() { return ids::test::run_all(); }
