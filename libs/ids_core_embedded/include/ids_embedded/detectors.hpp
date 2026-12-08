// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef IDS_EMBEDDED_DETECTORS_HPP
#define IDS_EMBEDDED_DETECTORS_HPP

#include "ids_embedded/types.hpp"

#include <cstddef>
#include <cstdint>

#ifndef IDS_ENABLE_LIDAR
#if defined(ESP_PLATFORM) || defined(ARDUINO)
#define IDS_ENABLE_LIDAR 0
#else
#define IDS_ENABLE_LIDAR 1
#endif
#endif

namespace ids {

// Physics-based 2-DOF (linear_x, angular_z) Kalman innovation chi-square guard
// fusing actuator command u_k, wheel/visual odometry, and IMU yaw/tilt telemetry.
class KinematicKalmanGuard {
public:
    void reset() noexcept;

    struct Result {
        bool evaluated{false};
        float chi2{0.0F};
        float vel_innovation_mps{0.0F};
        float yaw_innovation_rps{0.0F};
        float tilt_mag_rad{0.0F};
        float gyro_norm_rps{0.0F};
    };

    [[nodiscard]] Result update(const TelemetryCommand& cmd,
                                bool has_cmd,
                                const OdometrySample& odom,
                                bool has_odom,
                                const ImuSample& imu,
                                bool has_imu,
                                const IdsConfig& cfg,
                                uint64_t now_us) noexcept;

private:
    bool initialized_{false};
    uint64_t last_update_us_{0U};
    float v_est_{0.0F};
    float w_est_{0.0F};
    float p_v_{0.25F};
    float p_w_{0.25F};
};

// Two-sided tabular CUSUM change-point detector for slow bias/drift attacks.
class CusumDetector {
public:
    void reset() noexcept {
        pos_stat_ = 0.0F;
        neg_stat_ = 0.0F;
    }

    [[nodiscard]] float update(float sample, float target_mean, float slack, float cap = 20.0F) noexcept;
    [[nodiscard]] float score() const noexcept {
        return pos_stat_ > neg_stat_ ? pos_stat_ : neg_stat_;
    }

private:
    float pos_stat_{0.0F};
    float neg_stat_{0.0F};
};

#if IDS_ENABLE_LIDAR
// Ego-motion-gated 2D LiDAR range consistency guard (prevents doorway/rotation false alerts).
class RangeConsistencyChecker {
public:
    static constexpr size_t kMaxRays = 720U;

    void reset() noexcept;

    struct ScanReport {
        bool valid{false};
        uint32_t valid_rays{0U};
        uint32_t unexplained_jumps{0U};
        float jump_ratio{0.0F};
        float min_range_m{0.0F};
        float mean_range_m{0.0F};
    };

    [[nodiscard]] ScanReport evaluate(const float* ranges,
                                      size_t count,
                                      float range_min,
                                      float range_max,
                                      float ego_linear_mps,
                                      float ego_angular_rps,
                                      uint64_t now_us,
                                      float base_margin_m) noexcept;

private:
    std::array<float, kMaxRays> prev_ranges_{};
    size_t prev_count_{0U};
    uint64_t prev_ts_us_{0U};
    bool has_prev_{false};
};
#endif

} // namespace ids

#endif // IDS_EMBEDDED_DETECTORS_HPP
