// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_embedded/ids_engine.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <numeric>
#include <vector>

using Clock = std::chrono::steady_clock;

int main() {
    constexpr size_t kIterations = 100000U;
    ids::IdsConfig cfg{};
    cfg.auto_mitigate = false; // Measure pure detector throughput continuously
    ids::IdsEngine engine(cfg);
    engine.arm(1000000ULL);

    std::vector<double> lat_us;
    lat_us.reserve(kIterations);

    uint64_t sim_t = 1000000ULL;
    const auto bench_t0 = Clock::now();

    for (size_t i = 0; i < kIterations; ++i) {
        sim_t += 10000ULL;
        const bool inject_attack = (i % 250U) == 0U;
        const ids::TelemetryCommand cmd{
            sim_t, inject_attack ? 3.2F : 0.45F, 0.0F, 0.0F, 0.0F, 0.0F, 0.1F};
        const ids::OdometrySample odom{sim_t, 0.44F, 0.0F, 0.0F, 0.1F};
        const ids::CanFrame cf{sim_t, inject_attack ? 0x666U : 0x101U, 8U, false, false, {}};

        const auto t0 = Clock::now();
        engine.on_command(cmd, sim_t);
        engine.on_odometry(odom, sim_t);
        engine.on_can_frame(cf, sim_t);
        engine.tick(sim_t);
        const auto t1 = Clock::now();

        lat_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
    }

    const auto bench_t1 = Clock::now();
    const double total_s = std::chrono::duration<double>(bench_t1 - bench_t0).count();

    std::sort(lat_us.begin(), lat_us.end());
    const double mean = std::accumulate(lat_us.begin(), lat_us.end(), 0.0) / static_cast<double>(lat_us.size());
    const double p50 = lat_us[lat_us.size() / 2U];
    const double p95 = lat_us[(lat_us.size() * 95U) / 100U];
    const double p99 = lat_us[(lat_us.size() * 99U) / 100U];
    const double p_max = lat_us.back();

    const auto snap = engine.snapshot(sim_t);
    std::printf("=== ids_core_embedded Real Engine Benchmark (%zu frames) ===\n", kIterations);
    std::printf("Mean: %.3f us | P50: %.3f us | P95: %.3f us | P99: %.3f us | Max: %.3f us\n",
                mean, p50, p95, p99, p_max);
    std::printf("Throughput: %.0f frames/sec | Alerts emitted: %llu | Engine state size: %zu bytes\n",
                static_cast<double>(kIterations) / total_s,
                static_cast<unsigned long long>(snap.total_alerts),
                sizeof(ids::IdsEngine));
    return 0;
}
