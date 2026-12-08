// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_embedded/detectors.hpp"

#include <algorithm>
#include <cmath>

namespace ids {

void KinematicKalmanGuard::reset() noexcept {
    initialized_ = false;
    last_update_us_ = 0U;
    v_est_ = 0.0F;
    w_est_ = 0.0F;
    p_v_ = 0.25F;
    p_w_ = 0.25F;
}

KinematicKalmanGuard::Result KinematicKalmanGuard::update(const TelemetryCommand& cmd,
                                                          bool has_cmd,
                                                          const OdometrySample& odom,
                                                          bool has_odom,
                                                          const ImuSample& imu,
                                                          bool has_imu,
                                                          const IdsConfig& cfg,
                                                          uint64_t now_us) noexcept {
    Result out{};
    if (has_imu) {
        out.gyro_norm_rps = std::sqrt((imu.angular_vel_x * imu.angular_vel_x) +
                                      (imu.angular_vel_y * imu.angular_vel_y));
        float roll = imu.roll_rad;
        float pitch = imu.pitch_rad;
        // Fallback to gravity vector inclination if Euler angles were left 0 while accel is active
        if (roll == 0.0F && pitch == 0.0F && std::fabs(imu.accel_z) > 0.1F) {
            roll = std::atan2(imu.accel_y, imu.accel_z);
            pitch = std::atan2(-imu.accel_x,
                               std::sqrt((imu.accel_y * imu.accel_y) + (imu.accel_z * imu.accel_z)));
        }
        out.tilt_mag_rad = std::max(std::fabs(roll), std::fabs(pitch));
    }

    if (!has_cmd || !has_odom) {
        return out;
    }

    if (!initialized_) {
        initialized_ = true;
        last_update_us_ = now_us;
        v_est_ = odom.linear_x;
        w_est_ = odom.angular_z;
        p_v_ = 0.10F;
        p_w_ = 0.10F;
        out.evaluated = true;
        return out;
    }

    const float raw_dt = (now_us > last_update_us_)
                             ? static_cast<float>(now_us - last_update_us_) * 1.0e-6F
                             : 0.02F;
    const float dt = std::clamp(raw_dt, 0.005F, 0.50F);
    last_update_us_ = now_us;

    const float tau = std::max(cfg.actuator_tau_sec, 0.02F);
    const float alpha = std::exp(-dt / tau);
    const float v_pred = (alpha * v_est_) + ((1.0F - alpha) * cmd.linear_x);
    const float w_pred = (alpha * w_est_) + ((1.0F - alpha) * cmd.angular_z);

    // Process noise scales with dt
    constexpr float kQv = 0.18F;
    constexpr float kQw = 0.25F;
    const float pv_pred = (alpha * alpha * p_v_) + (kQv * dt);
    const float pw_pred = (alpha * alpha * p_w_) + (kQw * dt);

    // Measurement noise variances
    constexpr float kRvOdom = 0.05F;
    constexpr float kRwOdom = 0.08F;
    constexpr float kRwImu = 0.06F;

    const float r_v = odom.linear_x - v_pred;
    const float sv = pv_pred + kRvOdom;
    const float chi2_v = (r_v * r_v) / sv;

    float chi2_w = 0.0F;
    const float r_wo = odom.angular_z - w_pred;
    if (has_imu) {
        const float r_wi = imu.angular_vel_z - w_pred;
        // Exact 2x2 innovation covariance inverse for correlated yaw observations
        const float s00 = pw_pred + kRwOdom;
        const float s11 = pw_pred + kRwImu;
        const float s01 = pw_pred;
        const float det = (s00 * s11) - (s01 * s01);
        if (det > 1.0e-6F) {
            const float inv00 = s11 / det;
            const float inv11 = s00 / det;
            const float inv01 = -s01 / det;
            chi2_w = (r_wo * r_wo * inv00) + (2.0F * r_wo * r_wi * inv01) + (r_wi * r_wi * inv11);
        }
    } else {
        const float sw = pw_pred + kRwOdom;
        chi2_w = (r_wo * r_wo) / sw;
    }

    const float chi2_total = chi2_v + chi2_w;
    out.evaluated = true;
    out.chi2 = chi2_total;
    out.vel_innovation_mps = r_v;
    out.yaw_innovation_rps = r_wo;

    // Gated Kalman update: only fuse observations within anomaly gate so spoofed sensors cannot poison state.
    if (chi2_total <= cfg.kalman_chi2_threshold) {
        const float kv = pv_pred / sv;
        v_est_ = v_pred + (kv * r_v);
        p_v_ = (1.0F - kv) * pv_pred;

        const float sw_single = pw_pred + kRwOdom;
        const float kw = pw_pred / sw_single;
        w_est_ = w_pred + (kw * r_wo);
        p_w_ = (1.0F - kw) * pw_pred;
    } else {
        v_est_ = v_pred;
        w_est_ = w_pred;
        p_v_ = std::min(pv_pred, 0.50F);
        p_w_ = std::min(pw_pred, 0.50F);
    }

    return out;
}

float CusumDetector::update(float sample, float target_mean, float slack, float cap) noexcept {
    const float diff = sample - target_mean;
    pos_stat_ = std::clamp(pos_stat_ + diff - slack, 0.0F, cap);
    neg_stat_ = std::clamp(neg_stat_ - diff - slack, 0.0F, cap);
    return score();
}

#if IDS_ENABLE_LIDAR
void RangeConsistencyChecker::reset() noexcept {
    prev_ranges_.fill(0.0F);
    prev_count_ = 0U;
    prev_ts_us_ = 0U;
    has_prev_ = false;
}

RangeConsistencyChecker::ScanReport RangeConsistencyChecker::evaluate(const float* ranges,
                                                                      size_t count,
                                                                      float range_min,
                                                                      float range_max,
                                                                      float ego_linear_mps,
                                                                      float ego_angular_rps,
                                                                      uint64_t now_us,
                                                                      float base_margin_m) noexcept {
    ScanReport rep{};
    if (ranges == nullptr || count == 0U) {
        return rep;
    }
    const size_t n = std::min(count, kMaxRays);
    rep.valid = true;

    float min_r = range_max;
    double sum_r = 0.0;
    for (size_t i = 0U; i < n; ++i) {
        const float r = ranges[i];
        if (std::isfinite(r) && r >= range_min && r <= range_max) {
            min_r = std::min(min_r, r);
            sum_r += static_cast<double>(r);
            ++rep.valid_rays;
        }
    }
    rep.min_range_m = (rep.valid_rays > 0U) ? min_r : range_max;
    rep.mean_range_m =
        (rep.valid_rays > 0U) ? static_cast<float>(sum_r / static_cast<double>(rep.valid_rays)) : 0.0F;

    if (has_prev_ && prev_count_ == n) {
        const float dt_s = (now_us > prev_ts_us_)
                               ? std::clamp(static_cast<float>(now_us - prev_ts_us_) * 1.0e-6F, 0.01F, 1.0F)
                               : 0.1F;
        // Max range change explainable by ego translation + yaw sweep over ~1m lever arm
        const float ego_delta_budget =
            base_margin_m + ((std::fabs(ego_linear_mps) + (1.0F * std::fabs(ego_angular_rps))) * dt_s);

        // Compare finite-to-finite transitions while ignoring isolated doorway edges
        uint32_t comparable = 0U;
        uint32_t prev_valid = 0U;
        uint32_t lost_valid = 0U;
        for (size_t i = 0U; i < n; ++i) {
            const float cur = ranges[i];
            const float prev = prev_ranges_[i];
            const bool cur_ok = std::isfinite(cur) && cur >= range_min && cur <= range_max;
            const bool prev_ok = std::isfinite(prev) && prev >= range_min && prev <= range_max;
            if (prev_ok) {
                ++prev_valid;
            }
            if (cur_ok && prev_ok) {
                ++comparable;
                if (std::fabs(cur - prev) > ego_delta_budget) {
                    ++rep.unexplained_jumps;
                }
            } else if (!cur_ok && prev_ok) {
                ++lost_valid;
            }
        }
        if (comparable > 0U) {
            rep.jump_ratio = static_cast<float>(rep.unexplained_jumps) / static_cast<float>(comparable);
        }
        // Detect sudden mass blinding (e.g. >70% of valid rays wiped to NaN/Inf in one frame)
        if (prev_valid >= 16U && (static_cast<float>(lost_valid) / static_cast<float>(prev_valid)) > 0.70F) {
            rep.unexplained_jumps = std::max(rep.unexplained_jumps, lost_valid);
            rep.jump_ratio = std::max(rep.jump_ratio, static_cast<float>(lost_valid) / static_cast<float>(prev_valid));
        }
    }

    for (size_t i = 0U; i < n; ++i) {
        prev_ranges_[i] = ranges[i];
    }
    prev_count_ = n;
    prev_ts_us_ = now_us;
    has_prev_ = true;
    return rep;
}
#endif

} // namespace ids
