#include "ids_embedded/ids_engine.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace ids {

const char* to_string(IdsState state) noexcept {
    switch (state) {
    case IdsState::kInit:
        return "INIT";
    case IdsState::kMonitoring:
        return "MONITORING";
    case IdsState::kDegraded:
        return "DEGRADED";
    case IdsState::kSafeStop:
        return "SAFE_STOP";
    case IdsState::kFaultLock:
        return "FAULT_LOCK";
    }
    return "UNKNOWN";
}

const char* to_string(AttackType type) noexcept {
    switch (type) {
    case AttackType::kNone:
        return "NONE";
    case AttackType::kDosRate:
        return "DOS_RATE";
    case AttackType::kRogueBounds:
        return "ROGUE_BOUNDS";
    case AttackType::kSemanticMismatch:
        return "SEMANTIC_MISMATCH";
    case AttackType::kKalmanChiSq:
        return "KALMAN_CHISQ";
    case AttackType::kCusumDrift:
        return "CUSUM_DRIFT";
    case AttackType::kSensorSpoof:
        return "SENSOR_SPOOF";
    case AttackType::kImuDestabilized:
        return "IMU_DESTABILIZED";
    case AttackType::kCanFlood:
        return "CAN_FLOOD";
    case AttackType::kCanUnauthorizedId:
        return "CAN_UNAUTH_ID";
    case AttackType::kCanDlcMismatch:
        return "CAN_DLC_MISMATCH";
    case AttackType::kCanTimingAnomaly:
        return "CAN_TIMING";
    case AttackType::kWireAuthFailure:
        return "WIRE_AUTH_FAIL";
    case AttackType::kWireReplay:
        return "WIRE_REPLAY";
    case AttackType::kWatchdogTimeout:
        return "WATCHDOG_TIMEOUT";
    case AttackType::kRoguePublisher:
        return "ROGUE_PUBLISHER";
    case AttackType::kNetworkSynFlood:
        return "NET_SYN_FLOOD";
    }
    return "UNKNOWN";
}

const char* to_string(Severity sev) noexcept {
    switch (sev) {
    case Severity::kInfo:
        return "INFO";
    case Severity::kWarning:
        return "WARNING";
    case Severity::kCritical:
        return "CRITICAL";
    }
    return "UNKNOWN";
}

const char* to_string(PlatformKind kind) noexcept {
    switch (kind) {
    case PlatformKind::kGroundAgv:
        return "GROUND_AGV";
    case PlatformKind::kUav:
        return "UAV";
    }
    return "UNKNOWN";
}

void copy_cstr(char* dst, size_t dst_size, const char* src) noexcept {
    if (dst == nullptr || dst_size == 0U) {
        return;
    }
    if (src == nullptr) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0U;
    for (; i + 1U < dst_size && src[i] != '\0'; ++i) {
        dst[i] = src[i];
    }
    dst[i] = '\0';
}

IdsEngine::IdsEngine(const IdsConfig& cfg, uint32_t boot_epoch) noexcept
    : cfg_(cfg), audit_(cfg.hmac_key, boot_epoch) {}

void IdsEngine::reset(uint32_t boot_epoch) noexcept {
    state_ = IdsState::kInit;
    armed_ = false;
    cmd_tracker_.reset();
    scan_tracker_.reset();
    odom_tracker_.reset();
    last_cmd_ = TelemetryCommand{};
    last_odom_ = OdometrySample{};
    last_imu_ = ImuSample{};
    has_cmd_ = false;
    has_odom_ = false;
    has_imu_ = false;
    last_cmd_us_ = 0U;
    last_odom_us_ = 0U;
    last_heartbeat_us_ = 0U;
    last_analysis_us_ = 0U;
    kalman_.reset();
    cusum_.reset();
    range_checker_.reset();
    can_guard_.reset();
    replay_guard_.reset();
    audit_.reset(boot_epoch);
    event_queue_.clear();
    last_chi2_ = 0.0F;
    last_cusum_ = 0.0F;
    total_alerts_ = 0U;
    total_wire_rejected_ = 0U;
}

void IdsEngine::configure(const IdsConfig& cfg) noexcept {
    cfg_ = cfg;
    audit_.set_key(cfg.hmac_key);
}

void IdsEngine::arm(uint64_t now_us) noexcept {
    armed_ = true;
    last_heartbeat_us_ = now_us;
    if (state_ == IdsState::kInit || state_ == IdsState::kSafeStop) {
        state_ = IdsState::kMonitoring;
    }
}

void IdsEngine::trigger_estop(uint64_t now_us, const char* reason) noexcept {
    trigger_security_estop(now_us,
                           AttackType::kWatchdogTimeout,
                           DetectionTier::kTier3HardwareSafety,
                           "safety_interlock",
                           reason != nullptr ? reason : "Manual E-STOP");
}

void IdsEngine::trigger_security_estop(uint64_t now_us,
                                       AttackType attack_type,
                                       DetectionTier tier,
                                       const char* source,
                                       const char* detail) noexcept {
    armed_ = false;
    state_ = IdsState::kSafeStop;
    DetectionEvent ev{};
    ev.timestamp_us = now_us;
    ev.attack_type = attack_type;
    ev.tier = tier;
    ev.severity = Severity::kCritical;
    ev.confidence = 1.0F;
    ev.metric_value = 1.0F;
    ev.threshold = 0.0F;
    copy_cstr(ev.source.data(), ev.source.size(), source != nullptr ? source : "safety_interlock");
    copy_cstr(ev.detail.data(), ev.detail.size(), detail != nullptr ? detail : "Security E-STOP");
    raise_event(ev);
}

bool IdsEngine::rearm(uint64_t now_us, bool authorized) noexcept {
    if (!authorized) {
        return false;
    }
    kalman_.reset();
    cusum_.reset();
    range_checker_.reset();
    cmd_tracker_.reset();
    scan_tracker_.reset();
    odom_tracker_.reset();
    armed_ = true;
    last_heartbeat_us_ = now_us;
    state_ = IdsState::kMonitoring;
    return true;
}

void IdsEngine::on_command(const TelemetryCommand& cmd, uint64_t now_us) noexcept {
    cmd_tracker_.record(now_us);
    last_cmd_ = cmd;
    last_cmd_us_ = now_us;
    has_cmd_ = true;

    const uint32_t rate = cmd_tracker_.rate_hz(now_us);
    if (rate > cfg_.dos_rate_hz) {
        DetectionEvent ev{};
        ev.timestamp_us = now_us;
        ev.attack_type = AttackType::kDosRate;
        ev.tier = DetectionTier::kTier1Deterministic;
        ev.severity = Severity::kCritical;
        ev.confidence = std::min(1.0F, static_cast<float>(rate) / static_cast<float>(cfg_.dos_rate_hz));
        ev.metric_value = static_cast<float>(rate);
        ev.threshold = static_cast<float>(cfg_.dos_rate_hz);
        copy_cstr(ev.source.data(), ev.source.size(), "/cmd_vel");
        std::snprintf(ev.detail.data(),
                      ev.detail.size(),
                      "Command flood: %u Hz > %u Hz",
                      static_cast<unsigned int>(rate),
                      static_cast<unsigned int>(cfg_.dos_rate_hz));
        raise_event(ev);
        return;
    }

    // Immediate non-finite or kinematic envelope check
    const bool finite_ok = std::isfinite(cmd.linear_x) && std::isfinite(cmd.linear_y) &&
                           std::isfinite(cmd.linear_z) && std::isfinite(cmd.angular_x) &&
                           std::isfinite(cmd.angular_y) && std::isfinite(cmd.angular_z);
    if (!finite_ok) {
        DetectionEvent ev{};
        ev.timestamp_us = now_us;
        ev.attack_type = AttackType::kRogueBounds;
        ev.tier = DetectionTier::kTier1Deterministic;
        ev.severity = Severity::kCritical;
        ev.confidence = 1.0F;
        copy_cstr(ev.source.data(), ev.source.size(), "/cmd_vel");
        copy_cstr(ev.detail.data(), ev.detail.size(), "Non-finite NaN/Inf velocity command");
        raise_event(ev);
        return;
    }

    bool bounds_violated = (std::fabs(cmd.linear_x) > cfg_.max_linear_vel_mps) ||
                           (std::fabs(cmd.angular_z) > cfg_.max_angular_vel_rps);
    float peak_val = std::max(std::fabs(cmd.linear_x), std::fabs(cmd.angular_z));
    float limit_val =
        (std::fabs(cmd.linear_x) > cfg_.max_linear_vel_mps) ? cfg_.max_linear_vel_mps : cfg_.max_angular_vel_rps;

    if (!bounds_violated && cfg_.platform == PlatformKind::kUav) {
        if (std::fabs(cmd.linear_z) > cfg_.max_climb_rate_mps) {
            bounds_violated = true;
            peak_val = std::fabs(cmd.linear_z);
            limit_val = cfg_.max_climb_rate_mps;
        } else if (std::fabs(cmd.angular_x) > cfg_.max_angular_vel_rps ||
                   std::fabs(cmd.angular_y) > cfg_.max_angular_vel_rps) {
            bounds_violated = true;
            peak_val = std::max(std::fabs(cmd.angular_x), std::fabs(cmd.angular_y));
            limit_val = cfg_.max_angular_vel_rps;
        }
    }

    if (bounds_violated) {
        DetectionEvent ev{};
        ev.timestamp_us = now_us;
        ev.attack_type = AttackType::kRogueBounds;
        ev.tier = DetectionTier::kTier1Deterministic;
        ev.severity = Severity::kCritical;
        ev.confidence = 0.98F;
        ev.metric_value = peak_val;
        ev.threshold = limit_val;
        copy_cstr(ev.source.data(), ev.source.size(), "/cmd_vel");
        std::snprintf(ev.detail.data(),
                      ev.detail.size(),
                      "Kinematic envelope breach: %.2f > %.2f",
                      static_cast<double>(peak_val),
                      static_cast<double>(limit_val));
        raise_event(ev);
    }
}

void IdsEngine::on_odometry(const OdometrySample& odom, uint64_t now_us) noexcept {
    odom_tracker_.record(now_us);
    last_odom_ = odom;
    last_odom_us_ = now_us;
    has_odom_ = true;
}

void IdsEngine::on_imu(const ImuSample& imu, uint64_t now_us) noexcept {
    last_imu_ = imu;
    has_imu_ = true;

    const float gyro_norm = std::sqrt((imu.angular_vel_x * imu.angular_vel_x) +
                                      (imu.angular_vel_y * imu.angular_vel_y));
    if (gyro_norm > cfg_.max_gyro_norm_rps) {
        DetectionEvent ev{};
        ev.timestamp_us = now_us;
        ev.attack_type = AttackType::kImuDestabilized;
        ev.tier = DetectionTier::kTier1Deterministic;
        ev.severity = Severity::kCritical;
        ev.confidence = 0.94F;
        ev.metric_value = gyro_norm;
        ev.threshold = cfg_.max_gyro_norm_rps;
        copy_cstr(ev.source.data(), ev.source.size(), "/imu");
        std::snprintf(ev.detail.data(),
                      ev.detail.size(),
                      "Attitude rate destabilized: %.2f rad/s > %.2f",
                      static_cast<double>(gyro_norm),
                      static_cast<double>(cfg_.max_gyro_norm_rps));
        raise_event(ev);
        return;
    }

    if (cfg_.platform == PlatformKind::kUav) {
        float roll = imu.roll_rad;
        float pitch = imu.pitch_rad;
        if (roll == 0.0F && pitch == 0.0F && std::fabs(imu.accel_z) > 0.1F) {
            roll = std::atan2(imu.accel_y, imu.accel_z);
            pitch = std::atan2(-imu.accel_x,
                               std::sqrt((imu.accel_y * imu.accel_y) + (imu.accel_z * imu.accel_z)));
        }
        const float max_tilt = std::max(std::fabs(roll), std::fabs(pitch));
        if (max_tilt > cfg_.max_tilt_rad) {
            DetectionEvent ev{};
            ev.timestamp_us = now_us;
            ev.attack_type = AttackType::kImuDestabilized;
            ev.tier = DetectionTier::kTier1Deterministic;
            ev.severity = Severity::kCritical;
            ev.confidence = 0.95F;
            ev.metric_value = max_tilt;
            ev.threshold = cfg_.max_tilt_rad;
            copy_cstr(ev.source.data(), ev.source.size(), "/imu");
            std::snprintf(ev.detail.data(),
                          ev.detail.size(),
                          "UAV max tilt exceeded: %.2f rad > %.2f",
                          static_cast<double>(max_tilt),
                          static_cast<double>(cfg_.max_tilt_rad));
            raise_event(ev);
        }
    }
}

void IdsEngine::on_scan_ranges(const float* ranges,
                               size_t count,
                               float range_min,
                               float range_max,
                               uint64_t now_us) noexcept {
    scan_tracker_.record(now_us);
    const float ego_v = has_odom_ ? last_odom_.linear_x : 0.0F;
    const float ego_w = has_odom_ ? last_odom_.angular_z : 0.0F;
    const auto rep = range_checker_.evaluate(
        ranges, count, range_min, range_max, ego_v, ego_w, now_us, cfg_.scan_jump_margin_m);

    if (rep.valid && rep.jump_ratio > cfg_.scan_jump_ratio_threshold) {
        DetectionEvent ev{};
        ev.timestamp_us = now_us;
        ev.attack_type = AttackType::kSensorSpoof;
        ev.tier = DetectionTier::kTier1Deterministic;
        ev.severity = Severity::kCritical;
        ev.confidence = std::min(0.98F, 0.70F + (rep.jump_ratio * 0.5F));
        ev.metric_value = rep.jump_ratio;
        ev.threshold = cfg_.scan_jump_ratio_threshold;
        copy_cstr(ev.source.data(), ev.source.size(), "/scan");
        std::snprintf(ev.detail.data(),
                      ev.detail.size(),
                      "LiDAR spoof: %u rays jumped (ratio=%.2f > %.2f)",
                      static_cast<unsigned int>(rep.unexplained_jumps),
                      static_cast<double>(rep.jump_ratio),
                      static_cast<double>(cfg_.scan_jump_ratio_threshold));
        raise_event(ev);
    }
}

void IdsEngine::on_can_frame(const CanFrame& frame, uint64_t now_us) noexcept {
    CanFrame timed = frame;
    if (timed.timestamp_us == 0U) {
        timed.timestamp_us = now_us;
    }
    DetectionEvent ev{};
    if (can_guard_.evaluate(timed, cfg_.can_max_rate_hz, ev)) {
        raise_event(ev);
    }
}

void IdsEngine::on_heartbeat(uint64_t now_us) noexcept {
    last_heartbeat_us_ = now_us;
}

wire::DecodeStatus IdsEngine::ingest_wire_frame(const uint8_t* raw,
                                                  size_t raw_len,
                                                  uint64_t now_us,
                                                  wire::WireFrame* out_decoded) noexcept {
    wire::WireFrame frame{};
    const auto status = wire::decode_frame(raw, raw_len, cfg_.hmac_key, &replay_guard_, frame);
    if (status != wire::DecodeStatus::kOk) {
        ++total_wire_rejected_;
        if (status == wire::DecodeStatus::kBadHmac || status == wire::DecodeStatus::kReplayRejected) {
            DetectionEvent ev{};
            ev.timestamp_us = now_us;
            ev.attack_type =
                (status == wire::DecodeStatus::kReplayRejected) ? AttackType::kWireReplay : AttackType::kWireAuthFailure;
            ev.tier = DetectionTier::kTier0NetworkBus;
            ev.severity = Severity::kCritical;
            ev.confidence = 0.99F;
            ev.metric_value = static_cast<float>(total_wire_rejected_);
            ev.threshold = 0.0F;
            copy_cstr(ev.source.data(), ev.source.size(), "wire_auth");
            copy_cstr(ev.detail.data(),
                      ev.detail.size(),
                      (status == wire::DecodeStatus::kReplayRejected)
                          ? "Replay attack: stale wire sequence rejected"
                          : "Wire frame failed HMAC-SHA256 authentication");
            raise_event(ev);
        }
        return status;
    }

    if (out_decoded != nullptr) {
        *out_decoded = frame;
    }

    last_heartbeat_us_ = now_us;
    switch (frame.msg_type) {
    case wire::WireMsgType::kHeartbeat:
        on_heartbeat(now_us);
        break;
    case wire::WireMsgType::kCommandSample: {
        TelemetryCommand cmd{};
        if (wire::unpack_command(frame.payload.data(), frame.payload_len, now_us, cmd)) {
            on_command(cmd, now_us);
        }
        break;
    }
    case wire::WireMsgType::kCanFrame: {
        CanFrame cf{};
        if (wire::unpack_can_frame(frame.payload.data(), frame.payload_len, now_us, cf)) {
            on_can_frame(cf, now_us);
        }
        break;
    }
    case wire::WireMsgType::kArm:
        arm(now_us);
        break;
    case wire::WireMsgType::kSafeStop:
        trigger_estop(now_us, "Authenticated remote SAFE-STOP");
        break;
    case wire::WireMsgType::kRearm:
        (void)rearm(now_us, true);
        break;
    case wire::WireMsgType::kAlert: {
        DetectionEvent remote_ev{};
        if (wire::unpack_alert(frame.payload.data(), frame.payload_len, now_us, remote_ev)) {
            copy_cstr(remote_ev.source.data(), remote_ev.source.size(), "edge_mcu");
            raise_event(remote_ev);
        }
        break;
    }
    default:
        break;
    }
    return wire::DecodeStatus::kOk;
}

void IdsEngine::tick(uint64_t now_us) noexcept {
    // 1. Hardware/Companion heartbeat fail-closed watchdog
    if (cfg_.require_heartbeat && armed_ && state_ != IdsState::kSafeStop &&
        state_ != IdsState::kFaultLock && now_us > last_heartbeat_us_ &&
        (now_us - last_heartbeat_us_) > cfg_.heartbeat_timeout_us) {
        state_ = IdsState::kSafeStop;
        armed_ = false;
        DetectionEvent ev{};
        ev.timestamp_us = now_us;
        ev.attack_type = AttackType::kWatchdogTimeout;
        ev.tier = DetectionTier::kTier3HardwareSafety;
        ev.severity = Severity::kCritical;
        ev.confidence = 1.0F;
        ev.metric_value = static_cast<float>(now_us - last_heartbeat_us_) * 1.0e-3F;
        ev.threshold = static_cast<float>(cfg_.heartbeat_timeout_us) * 1.0e-3F;
        copy_cstr(ev.source.data(), ev.source.size(), "watchdog");
        copy_cstr(ev.detail.data(), ev.detail.size(), "Companion heartbeat timeout -> SAFE_STOP");
        raise_event(ev);
        return;
    }

    if (state_ == IdsState::kSafeStop || state_ == IdsState::kFaultLock || !armed_) {
        return;
    }

    // 2. Run physics Kalman & CUSUM analysis at up to 20 Hz (50ms) when streams are fresh
    if (now_us > last_analysis_us_ && (now_us - last_analysis_us_) < 50000ULL) {
        return;
    }
    last_analysis_us_ = now_us;

    const bool cmd_fresh = has_cmd_ && (now_us >= last_cmd_us_) && ((now_us - last_cmd_us_) < 1000000ULL);
    const bool odom_fresh = has_odom_ && (now_us >= last_odom_us_) && ((now_us - last_odom_us_) < 1000000ULL);

    if (cmd_fresh && odom_fresh) {
        const auto gated_cmd = filter_actuator_command(last_cmd_);
        const auto k_res =
            kalman_.update(gated_cmd, cmd_fresh, last_odom_, odom_fresh, last_imu_, has_imu_, cfg_, now_us);
        if (k_res.evaluated) {
            last_chi2_ = k_res.chi2;
            const float c_score =
                cusum_.update(k_res.vel_innovation_mps, 0.0F, cfg_.cusum_slack);
            last_cusum_ = c_score;

            if (k_res.chi2 > cfg_.kalman_chi2_threshold) {
                DetectionEvent ev{};
                ev.timestamp_us = now_us;
                ev.attack_type = AttackType::kKalmanChiSq;
                ev.tier = DetectionTier::kTier2StatisticalPhysics;
                ev.severity = Severity::kCritical;
                ev.confidence = std::min(0.99F, 0.75F + (k_res.chi2 / (cfg_.kalman_chi2_threshold * 4.0F)));
                ev.metric_value = k_res.chi2;
                ev.threshold = cfg_.kalman_chi2_threshold;
                copy_cstr(ev.source.data(), ev.source.size(), "kalman_guard");
                std::snprintf(ev.detail.data(),
                              ev.detail.size(),
                              "Kalman chi2 innovation breach: %.2f > %.2f",
                              static_cast<double>(k_res.chi2),
                              static_cast<double>(cfg_.kalman_chi2_threshold));
                raise_event(ev);
            } else if (c_score > cfg_.cusum_threshold && state_ == IdsState::kMonitoring) {
                DetectionEvent ev{};
                ev.timestamp_us = now_us;
                ev.attack_type = AttackType::kCusumDrift;
                ev.tier = DetectionTier::kTier2StatisticalPhysics;
                ev.severity = Severity::kWarning;
                ev.confidence = 0.75F;
                ev.metric_value = c_score;
                ev.threshold = cfg_.cusum_threshold;
                copy_cstr(ev.source.data(), ev.source.size(), "cusum_drift");
                std::snprintf(ev.detail.data(),
                              ev.detail.size(),
                              "Persistent kinematic bias drift: CUSUM=%.2f > %.2f",
                              static_cast<double>(c_score),
                              static_cast<double>(cfg_.cusum_threshold));
                raise_event(ev);
            }
        }
    }
}

void IdsEngine::raise_event(const DetectionEvent& ev) noexcept {
    ++total_alerts_;
    if (cfg_.auto_mitigate) {
        if (ev.severity == Severity::kCritical || ev.confidence >= 0.90F) {
            state_ = IdsState::kSafeStop;
            armed_ = false;
        } else if (ev.severity == Severity::kWarning && state_ == IdsState::kMonitoring) {
            state_ = IdsState::kDegraded;
        }
    }
    event_queue_.push_overwrite(ev);
    (void)audit_.append(ev);
}

bool IdsEngine::sto_allow_actuators() const noexcept {
    return armed_ && (state_ == IdsState::kMonitoring || state_ == IdsState::kDegraded);
}

TelemetryCommand IdsEngine::filter_actuator_command(const TelemetryCommand& raw_cmd) const noexcept {
    if (!sto_allow_actuators()) {
        TelemetryCommand safe{};
        safe.timestamp_us = raw_cmd.timestamp_us;
        if (cfg_.platform == PlatformKind::kUav && state_ == IdsState::kSafeStop) {
            safe.linear_z = -0.2F; // Controlled hover-descent instead of freefall
        }
        return safe;
    }

    TelemetryCommand out = raw_cmd;
    // Even in DEGRADED mode, clamp velocities to 50% safe envelope
    const float scale = (state_ == IdsState::kDegraded) ? 0.5F : 1.0F;
    out.linear_x = std::clamp(out.linear_x, -cfg_.max_linear_vel_mps * scale, cfg_.max_linear_vel_mps * scale);
    out.angular_z = std::clamp(out.angular_z, -cfg_.max_angular_vel_rps * scale, cfg_.max_angular_vel_rps * scale);
    if (cfg_.platform == PlatformKind::kUav) {
        out.linear_z = std::clamp(out.linear_z, -cfg_.max_climb_rate_mps * scale, cfg_.max_climb_rate_mps * scale);
    }
    return out;
}

EngineSnapshot IdsEngine::snapshot(uint64_t now_us) noexcept {
    EngineSnapshot snap{};
    snap.state = state_;
    snap.sto_allow_actuators = sto_allow_actuators();
    snap.cmd_rate_hz = cmd_tracker_.rate_hz(now_us);
    snap.scan_rate_hz = scan_tracker_.rate_hz(now_us);
    snap.odom_rate_hz = odom_tracker_.rate_hz(now_us);
    snap.can_rate_hz = can_guard_.bus_rate_hz(now_us);
    snap.cmd_iat_variance = cmd_tracker_.iat_variance();
    snap.last_chi2_score = last_chi2_;
    snap.last_cusum_score = last_cusum_;
    snap.total_alerts = total_alerts_;
    snap.total_wire_rejected = total_wire_rejected_;
    return snap;
}

} // namespace ids
