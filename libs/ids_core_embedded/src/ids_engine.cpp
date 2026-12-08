// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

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
    case AttackType::kHardwareFault:
        return "HW_FAULT";
    }
    return "UNKNOWN";
}

void IdsConfig::apply_master_key(const std::array<uint8_t, kHmacKeyBytes>& master_key) noexcept {
    crypto::derive_domain_subkey(master_key, "IDS-WIRE-AUTH-V1", hmac_key);
    crypto::derive_domain_subkey(master_key, "IDS-AUDIT-CHAIN-V1", audit_hmac_key);
    crypto::derive_domain_subkey(master_key, "IDS-WIRE-AEAD-V2", aead_key);
    has_separate_audit_key = true;
    allow_default_dev_key = false;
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

IdsEngine::IdsEngine(const IdsConfig& cfg, uint32_t boot_epoch, uint16_t local_node_id) noexcept
    : cfg_(cfg), local_node_id_(local_node_id), audit_(cfg.effective_audit_key(), boot_epoch) {
    wire_prepared_key_.init(cfg_.hmac_key.data(), cfg_.hmac_key.size());
}

void IdsEngine::reset(uint32_t boot_epoch) noexcept {
    state_ = IdsState::kInit;
    armed_ = false;
    next_tx_seq_ = 1U;
    cmd_tracker_.reset();
#if IDS_ENABLE_LIDAR
    scan_tracker_.reset();
#endif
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
    cmd_changed_us_ = 0U;
    semantic_breach_ticks_ = 0U;
    sto_mismatch_streak_ = 0U;
    pending_challenge_target_ = 0U;
    pending_challenge_nonce_ = 0U;
    last_challenge_tx_us_ = 0U;
    has_pending_ctrl_tx_ = false;
    kalman_.reset();
    cusum_.reset();
#if IDS_ENABLE_LIDAR
    range_checker_.reset();
#endif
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
    wire_prepared_key_.init(cfg_.hmac_key.data(), cfg_.hmac_key.size());
    const auto& audit_k = cfg_.effective_audit_key();
    audit_.set_key(audit_k);
}

void IdsEngine::arm(uint64_t now_us) noexcept {
    if (state_ == IdsState::kFaultLock || !key_provisioned_) {
        return;
    }
    armed_ = true;
    last_heartbeat_us_ = now_us;
    if (state_ == IdsState::kInit || state_ == IdsState::kSafeStop) {
        state_ = IdsState::kMonitoring;
    }
}

void IdsEngine::trigger_estop(uint64_t now_us, const char* reason) noexcept {
    if (state_ == IdsState::kFaultLock) {
        armed_ = false;
        return;
    }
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
    if (state_ != IdsState::kFaultLock) {
        state_ = IdsState::kSafeStop;
    }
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
    if (!authorized || state_ == IdsState::kFaultLock || !key_provisioned_) {
        return false;
    }
    kalman_.reset();
    cusum_.reset();
#if IDS_ENABLE_LIDAR
    range_checker_.reset();
    scan_tracker_.reset();
#endif
    cmd_tracker_.reset();
    odom_tracker_.reset();
    semantic_breach_ticks_ = 0U;
    armed_ = true;
    last_heartbeat_us_ = now_us;
    state_ = IdsState::kMonitoring;
    return true;
}

bool IdsEngine::clear_hardware_fault(uint64_t now_us, bool hardware_ok) noexcept {
    if (!hardware_ok) {
        return false;
    }
    sto_mismatch_streak_ = 0U;
    if (state_ == IdsState::kFaultLock) {
        state_ = IdsState::kSafeStop;
        armed_ = false;
        last_heartbeat_us_ = now_us;
    }
    return true;
}

void IdsEngine::report_sto_feedback(bool commanded_allow, bool measured_high, uint64_t now_us) noexcept {
    if (commanded_allow == measured_high) {
        sto_mismatch_streak_ = 0U;
        return;
    }
    if (sto_mismatch_streak_ < 255U) {
        ++sto_mismatch_streak_;
    }
    // Two consecutive mismatched samples filter single-cycle switching transitions.
    if (sto_mismatch_streak_ >= 2U && state_ != IdsState::kFaultLock) {
        armed_ = false;
        state_ = IdsState::kFaultLock;
        DetectionEvent ev{};
        ev.timestamp_us = now_us;
        ev.attack_type = AttackType::kHardwareFault;
        ev.tier = DetectionTier::kTier3HardwareSafety;
        ev.severity = Severity::kCritical;
        ev.confidence = 1.0F;
        ev.metric_value = measured_high ? 1.0F : 0.0F;
        ev.threshold = commanded_allow ? 1.0F : 0.0F;
        copy_cstr(ev.source.data(), ev.source.size(), "sto_pin_fb");
        std::snprintf(ev.detail.data(),
                      ev.detail.size(),
                      "STO hardware feedback fault: cmd=%d measured=%d -> FAULT_LOCK",
                      commanded_allow ? 1 : 0,
                      measured_high ? 1 : 0);
        raise_event(ev);
    }
}

void IdsEngine::on_command(const TelemetryCommand& cmd, uint64_t now_us) noexcept {
    cmd_tracker_.record(now_us);
    if (!has_cmd_ || std::fabs(cmd.linear_x - last_cmd_.linear_x) > 0.08F ||
        std::fabs(cmd.angular_z - last_cmd_.angular_z) > 0.15F) {
        cmd_changed_us_ = now_us;
    }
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
#if IDS_ENABLE_LIDAR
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
#else
    (void)ranges;
    (void)count;
    (void)range_min;
    (void)range_max;
    (void)now_us;
#endif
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
    const auto auth_status = wire::decode_frame(
        raw, raw_len, wire_prepared_key_, nullptr, frame, &cfg_.aead_key, cfg_.require_wire_aead);
    if (auth_status != wire::DecodeStatus::kOk) {
        ++total_wire_rejected_;
        if (auth_status == wire::DecodeStatus::kBadHmac) {
            // Rate-limit authentication failures instead of E-stopping on a
            // single forged/malformed frame. Only escalate when the threshold
            // is exceeded within the configured window.
            if (now_us >= wire_auth_window_start_) {
                if (now_us > wire_auth_window_end_) {
                    wire_auth_window_start_ = now_us;
                    wire_auth_window_end_ = now_us + cfg_.wire_auth_window_us;
                    wire_auth_fail_count_ = 1U;
                } else {
                    ++wire_auth_fail_count_;
                }
            } else {
                wire_auth_window_start_ = now_us;
                wire_auth_window_end_ = now_us + cfg_.wire_auth_window_us;
                wire_auth_fail_count_ = 1U;
            }
            if (wire_auth_fail_count_ >= cfg_.wire_auth_fail_threshold) {
                DetectionEvent ev{};
                ev.timestamp_us = now_us;
                ev.attack_type = AttackType::kWireAuthFailure;
                ev.tier = DetectionTier::kTier0NetworkBus;
                ev.severity = Severity::kCritical;
                ev.confidence = 0.99F;
                ev.metric_value = static_cast<float>(wire_auth_fail_count_);
                ev.threshold = static_cast<float>(cfg_.wire_auth_fail_threshold);
                copy_cstr(ev.source.data(), ev.source.size(), "wire_auth");
                copy_cstr(ev.detail.data(),
                          ev.detail.size(),
                          "Wire HMAC failure threshold exceeded");
                raise_event(ev);
                wire_auth_fail_count_ = 0U;
            }
        }
        return auth_status;
    }

    // Authenticated control frames handling reboot anti-replay sync & challenge-response
    bool replay_ok = false;
    if (frame.msg_type == wire::WireMsgType::kChallengeAck) {
        uint32_t epoch = 0U;
        uint32_t start_seq = 0U;
        uint64_t nonce = 0ULL;
        if (wire::unpack_session_sync(frame.payload.data(), frame.payload_len, epoch, start_seq, nonce) &&
            pending_challenge_nonce_ != 0ULL && frame.node_id == pending_challenge_target_ &&
            nonce == pending_challenge_nonce_) {
            pending_challenge_nonce_ = 0ULL;
            pending_challenge_target_ = 0U;
            replay_guard_.resync_node(frame.node_id, epoch, frame.seq_num);
            replay_ok = true;
        } else {
            replay_ok = replay_guard_.check_and_accept(frame.node_id, frame.seq_num);
        }
    } else if (frame.msg_type == wire::WireMsgType::kSessionSync) {
        uint32_t epoch = 0U;
        uint32_t start_seq = 0U;
        uint64_t nonce = 0ULL;
        if (wire::unpack_session_sync(frame.payload.data(), frame.payload_len, epoch, start_seq, nonce)) {
            replay_ok = replay_guard_.try_advance_epoch(frame.node_id, epoch, frame.seq_num);
        }
        if (!replay_ok) {
            replay_ok = replay_guard_.check_and_accept(frame.node_id, frame.seq_num);
        }
    } else if (frame.msg_type == wire::WireMsgType::kChallenge) {
        // Rate-limited challenge responder does not mutate IDS state if replayed.
        replay_ok = replay_guard_.check_and_accept(frame.node_id, frame.seq_num);
        if (!replay_ok && (now_us >= last_challenge_tx_us_) &&
            (now_us - last_challenge_tx_us_) >= 250000ULL) {
            uint16_t target_id = 0U;
            uint16_t challenger_id = 0U;
            uint64_t nonce = 0ULL;
            if (wire::unpack_challenge(
                    frame.payload.data(), frame.payload_len, target_id, challenger_id, nonce) &&
                (target_id == local_node_id_ || target_id == 0U)) {
                pending_ctrl_tx_ = wire::WireFrame{};
                pending_ctrl_tx_.msg_type = wire::WireMsgType::kChallengeAck;
                pending_ctrl_tx_.node_id = local_node_id_;
                pending_ctrl_tx_.seq_num = next_tx_seq_++;
                pending_ctrl_tx_.timestamp_us = now_us;
                pending_ctrl_tx_.payload_len = wire::pack_session_sync(
                    audit_.boot_epoch(), next_tx_seq_, nonce,
                    pending_ctrl_tx_.payload.data(), pending_ctrl_tx_.payload.size());
                has_pending_ctrl_tx_ = true;
                last_challenge_tx_us_ = now_us;
            }
            return wire::DecodeStatus::kReplayRejected;
        }
    } else {
        replay_ok = replay_guard_.check_and_accept(frame.node_id, frame.seq_num);
    }

    if (!replay_ok) {
        ++total_wire_rejected_;
        DetectionEvent ev{};
        ev.timestamp_us = now_us;
        ev.attack_type = AttackType::kWireReplay;
        ev.tier = DetectionTier::kTier0NetworkBus;
        ev.severity = Severity::kCritical;
        ev.confidence = 0.99F;
        ev.metric_value = static_cast<float>(total_wire_rejected_);
        ev.threshold = 0.0F;
        copy_cstr(ev.source.data(), ev.source.size(), "wire_auth");
        copy_cstr(ev.detail.data(),
                  ev.detail.size(),
                  "Replay attack: stale wire sequence rejected");
        raise_event(ev);

        if (now_us >= last_challenge_tx_us_ && (now_us - last_challenge_tx_us_) >= 250000ULL) {
            uint64_t nonce = (now_us ^ (total_wire_rejected_ * 0x9E3779B97F4A7C15ULL) ^
                              static_cast<uint64_t>(frame.seq_num) << 32U) |
                             1ULL;
            pending_challenge_target_ = frame.node_id;
            pending_challenge_nonce_ = nonce;
            pending_ctrl_tx_ = wire::WireFrame{};
            pending_ctrl_tx_.msg_type = wire::WireMsgType::kChallenge;
            pending_ctrl_tx_.node_id = local_node_id_;
            pending_ctrl_tx_.seq_num = next_tx_seq_++;
            pending_ctrl_tx_.timestamp_us = now_us;
            pending_ctrl_tx_.payload_len = wire::pack_challenge(
                frame.node_id, local_node_id_, nonce,
                pending_ctrl_tx_.payload.data(), pending_ctrl_tx_.payload.size());
            has_pending_ctrl_tx_ = true;
            last_challenge_tx_us_ = now_us;
        }
        return wire::DecodeStatus::kReplayRejected;
    }

    if (out_decoded != nullptr) {
        *out_decoded = frame;
    }

    last_heartbeat_us_ = now_us;
    switch (frame.msg_type) {
    case wire::WireMsgType::kHeartbeat:
        on_heartbeat(now_us);
        break;
    case wire::WireMsgType::kChallenge: {
        uint16_t target_id = 0U;
        uint16_t challenger_id = 0U;
        uint64_t nonce = 0ULL;
        if (wire::unpack_challenge(
                frame.payload.data(), frame.payload_len, target_id, challenger_id, nonce) &&
            (target_id == local_node_id_ || target_id == 0U)) {
            pending_ctrl_tx_ = wire::WireFrame{};
            pending_ctrl_tx_.msg_type = wire::WireMsgType::kChallengeAck;
            pending_ctrl_tx_.node_id = local_node_id_;
            pending_ctrl_tx_.seq_num = next_tx_seq_++;
            pending_ctrl_tx_.timestamp_us = now_us;
            pending_ctrl_tx_.payload_len = wire::pack_session_sync(
                audit_.boot_epoch(), next_tx_seq_, nonce,
                pending_ctrl_tx_.payload.data(), pending_ctrl_tx_.payload.size());
            has_pending_ctrl_tx_ = true;
        }
        break;
    }
    case wire::WireMsgType::kSessionSync:
    case wire::WireMsgType::kChallengeAck:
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

    // 1b. Enforce CAN max_period_us missing-frame / ECU silence watchdogs
    DetectionEvent can_to_ev{};
    if (can_guard_.check_timeouts(now_us, can_to_ev)) {
        raise_event(can_to_ev);
        return;
    }

    // 2. Run physics Kalman, semantic steady-state, & CUSUM analysis at up to 20 Hz (50ms) when fresh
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

            // Semantic mismatch guard: check post-ramp steady-state agreement & sign opposition
            const uint64_t settle_us =
                static_cast<uint64_t>(std::max(cfg_.actuator_tau_sec, 0.05F) * 3.0F * 1.0e6F);
            const bool settled = (now_us >= cmd_changed_us_) && ((now_us - cmd_changed_us_) >= settle_us);
            const float vel_err = std::fabs(gated_cmd.linear_x - last_odom_.linear_x);
            const bool reverse_sign = (gated_cmd.linear_x * last_odom_.linear_x) < -0.15F;
            if (reverse_sign || (settled && vel_err > cfg_.semantic_vel_tolerance_mps)) {
                ++semantic_breach_ticks_;
            } else {
                semantic_breach_ticks_ = 0U;
            }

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
            } else if (semantic_breach_ticks_ >= 6U || (reverse_sign && semantic_breach_ticks_ >= 2U)) {
                DetectionEvent ev{};
                ev.timestamp_us = now_us;
                ev.attack_type = AttackType::kSemanticMismatch;
                ev.tier = DetectionTier::kTier1Deterministic;
                ev.severity = Severity::kCritical;
                ev.confidence = 0.94F;
                ev.metric_value = vel_err;
                ev.threshold = cfg_.semantic_vel_tolerance_mps;
                copy_cstr(ev.source.data(), ev.source.size(), "semantic_guard");
                std::snprintf(ev.detail.data(),
                              ev.detail.size(),
                              "Semantic cmd/odom mismatch: |%.2f - %.2f|=%.2f > %.2f",
                              static_cast<double>(gated_cmd.linear_x),
                              static_cast<double>(last_odom_.linear_x),
                              static_cast<double>(vel_err),
                              static_cast<double>(cfg_.semantic_vel_tolerance_mps));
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

bool IdsEngine::pop_control_tx(wire::WireFrame& out_frame) noexcept {
    if (!has_pending_ctrl_tx_) {
        return false;
    }
    out_frame = pending_ctrl_tx_;
    has_pending_ctrl_tx_ = false;
    return true;
}

void IdsEngine::raise_event(const DetectionEvent& ev) noexcept {
    ++total_alerts_;
    if (cfg_.auto_mitigate) {
        if (ev.severity == Severity::kCritical || ev.confidence >= 0.90F) {
            if (state_ != IdsState::kFaultLock) {
                state_ = IdsState::kSafeStop;
            }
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
#if IDS_ENABLE_LIDAR
    snap.scan_rate_hz = scan_tracker_.rate_hz(now_us);
#else
    snap.scan_rate_hz = 0U;
#endif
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
