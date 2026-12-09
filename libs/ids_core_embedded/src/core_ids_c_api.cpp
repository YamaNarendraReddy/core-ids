// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "core-ids.h"

#include <cstring>
#include <new>

namespace {

constexpr uint32_t kCtxMagic = 0x4B4F5245U; // "CORE"
constexpr size_t kEngineSize = sizeof(ids::IdsEngine);
constexpr size_t kEngineAlign = alignof(ids::IdsEngine);

static_assert(sizeof(core_ids_ctx_t::storage) >= kEngineSize,
              "core_ids_ctx_t::storage too small for ids::IdsEngine");
static_assert(alignof(core_ids_ctx_t) >= kEngineAlign,
              "core_ids_ctx_t alignment insufficient for ids::IdsEngine");

[[nodiscard]] ids::IdsEngine* as_engine(core_ids_ctx_t* ctx) noexcept {
    if (ctx == nullptr || ctx->magic != kCtxMagic) {
        return nullptr;
    }
    return std::launder(static_cast<ids::IdsEngine*>(static_cast<void*>(ctx->storage)));
}

[[nodiscard]] const ids::IdsEngine* as_engine_const(const core_ids_ctx_t* ctx) noexcept {
    if (ctx == nullptr || ctx->magic != kCtxMagic) {
        return nullptr;
    }
    return std::launder(static_cast<const ids::IdsEngine*>(static_cast<const void*>(ctx->storage)));
}

void sync_events(core_ids_ctx_t* ctx, ids::IdsEngine* eng) noexcept {
    ids::DetectionEvent ev{};
    while (eng->pop_event(ev)) {
        if (ev.attack_type != ids::AttackType::kNone) {
            ctx->last_attack = static_cast<uint8_t>(ev.attack_type);
        }
    }
}

[[nodiscard]] ids::IdsConfig to_cpp_config(const core_ids_config_t* cfg) noexcept {
    ids::IdsConfig out{};
    if (cfg == nullptr) {
        return out;
    }
    out.platform = (cfg->platform == CORE_IDS_PLATFORM_UAV) ? ids::PlatformKind::kUav
                                                            : ids::PlatformKind::kGroundAgv;
    if (cfg->dos_rate_hz > 0U) {
        out.dos_rate_hz = cfg->dos_rate_hz;
    }
    if (cfg->can_max_rate_hz > 0U) {
        out.can_max_rate_hz = cfg->can_max_rate_hz;
    }
    if (cfg->max_linear_vel_mps > 0.0F) {
        out.max_linear_vel_mps = cfg->max_linear_vel_mps;
    }
    if (cfg->max_angular_vel_rps > 0.0F) {
        out.max_angular_vel_rps = cfg->max_angular_vel_rps;
    }
    if (cfg->max_gyro_norm_rps > 0.0F) {
        out.max_gyro_norm_rps = cfg->max_gyro_norm_rps;
    }
    if (cfg->kalman_chi2_threshold > 0.0F) {
        out.kalman_chi2_threshold = cfg->kalman_chi2_threshold;
    }
    if (cfg->heartbeat_timeout_us > 0ULL) {
        out.heartbeat_timeout_us = cfg->heartbeat_timeout_us;
    }
    out.auto_mitigate = cfg->auto_mitigate;
    out.require_heartbeat = cfg->require_heartbeat;
    if (cfg->has_master_key) {
        std::array<uint8_t, ids::kHmacKeyBytes> key{};
        std::memcpy(key.data(), cfg->master_key, key.size());
        out.apply_master_key(key);
    }
    return out;
}

} // namespace

extern "C" {

size_t core_ids_sizeof_engine(void) {
    return sizeof(ids::IdsEngine);
}

size_t core_ids_sizeof_ctx(void) {
    return sizeof(core_ids_ctx_t);
}

void core_ids_config_init(core_ids_config_t* cfg) {
    if (cfg == nullptr) {
        return;
    }
    const ids::IdsConfig defaults{};
    *cfg = core_ids_config_t{};
    cfg->platform = CORE_IDS_PLATFORM_GROUND_AGV;
    cfg->dos_rate_hz = defaults.dos_rate_hz;
    cfg->can_max_rate_hz = defaults.can_max_rate_hz;
    cfg->max_linear_vel_mps = defaults.max_linear_vel_mps;
    cfg->max_angular_vel_rps = defaults.max_angular_vel_rps;
    cfg->max_gyro_norm_rps = defaults.max_gyro_norm_rps;
    cfg->kalman_chi2_threshold = defaults.kalman_chi2_threshold;
    cfg->heartbeat_timeout_us = defaults.heartbeat_timeout_us;
    cfg->auto_mitigate = defaults.auto_mitigate;
    cfg->require_heartbeat = defaults.require_heartbeat;
    cfg->has_master_key = false;
}

bool core_ids_init(core_ids_ctx_t* ctx,
                   const core_ids_config_t* cfg,
                   uint32_t boot_epoch,
                   uint16_t node_id) {
    if (ctx == nullptr) {
        return false;
    }
    const ids::IdsConfig cpp_cfg = to_cpp_config(cfg);
    // Re-construct cleanly in caller-provided static buffer (no heap allocation).
    if (ctx->magic == kCtxMagic) {
        ids::IdsEngine* existing = as_engine(ctx);
        if (existing != nullptr) {
            existing->~IdsEngine();
        }
    }
    std::memset(ctx->storage, 0, sizeof(ctx->storage));
    ids::IdsEngine* eng = new (ctx->storage) ids::IdsEngine(cpp_cfg, boot_epoch, node_id);
    ctx->magic = kCtxMagic;
    ctx->last_attack = static_cast<uint8_t>(ids::AttackType::kNone);
    ctx->reserved[0] = 0U;
    ctx->reserved[1] = 0U;
    ctx->reserved[2] = 0U;
    sync_events(ctx, eng);
    return true;
}

void core_ids_arm(core_ids_ctx_t* ctx, uint64_t now_us) {
    ids::IdsEngine* eng = as_engine(ctx);
    if (eng == nullptr) {
        return;
    }
    eng->arm(now_us);
    sync_events(ctx, eng);
}

void core_ids_estop(core_ids_ctx_t* ctx, uint64_t now_us, const char* reason) {
    ids::IdsEngine* eng = as_engine(ctx);
    if (eng == nullptr) {
        return;
    }
    eng->trigger_estop(now_us, (reason != nullptr) ? reason : "Operator/HW E-STOP");
    sync_events(ctx, eng);
}

bool core_ids_rearm(core_ids_ctx_t* ctx, uint64_t now_us, bool authorized) {
    ids::IdsEngine* eng = as_engine(ctx);
    if (eng == nullptr) {
        return false;
    }
    const bool ok = eng->rearm(now_us, authorized);
    if (ok) {
        ctx->last_attack = static_cast<uint8_t>(ids::AttackType::kNone);
    }
    sync_events(ctx, eng);
    return ok;
}

void core_ids_load_default_can_rules(core_ids_ctx_t* ctx) {
    ids::IdsEngine* eng = as_engine(ctx);
    if (eng == nullptr) {
        return;
    }
    ids::load_default_can_rules(eng->can_guard());
}

void core_ids_heartbeat(core_ids_ctx_t* ctx, uint64_t now_us) {
    ids::IdsEngine* eng = as_engine(ctx);
    if (eng == nullptr) {
        return;
    }
    eng->on_heartbeat(now_us);
    sync_events(ctx, eng);
}

void core_ids_drive(core_ids_ctx_t* ctx,
                    float linear_x_mps,
                    float angular_z_rps,
                    uint64_t now_us) {
    ids::IdsEngine* eng = as_engine(ctx);
    if (eng == nullptr) {
        return;
    }
    ids::TelemetryCommand cmd{};
    cmd.timestamp_us = now_us;
    cmd.linear_x = linear_x_mps;
    cmd.angular_z = angular_z_rps;
    eng->on_command(cmd, now_us);
    sync_events(ctx, eng);
}

void core_ids_odom(core_ids_ctx_t* ctx,
                   float linear_x_mps,
                   float angular_z_rps,
                   uint64_t now_us) {
    ids::IdsEngine* eng = as_engine(ctx);
    if (eng == nullptr) {
        return;
    }
    ids::OdometrySample odom{};
    odom.timestamp_us = now_us;
    odom.linear_x = linear_x_mps;
    odom.angular_z = angular_z_rps;
    eng->on_odometry(odom, now_us);
    sync_events(ctx, eng);
}

void core_ids_imu(core_ids_ctx_t* ctx,
                  float gyro_z_rps,
                  float roll_rad,
                  float pitch_rad,
                  uint64_t now_us) {
    ids::IdsEngine* eng = as_engine(ctx);
    if (eng == nullptr) {
        return;
    }
    ids::ImuSample imu{};
    imu.timestamp_us = now_us;
    imu.angular_vel_z = gyro_z_rps;
    imu.roll_rad = roll_rad;
    imu.pitch_rad = pitch_rad;
    eng->on_imu(imu, now_us);
    sync_events(ctx, eng);
}

void core_ids_can_frame(core_ids_ctx_t* ctx,
                        uint32_t can_id,
                        const uint8_t* data,
                        uint8_t dlc,
                        bool extended_id,
                        bool rtr,
                        uint64_t now_us) {
    ids::IdsEngine* eng = as_engine(ctx);
    if (eng == nullptr) {
        return;
    }
    ids::CanFrame frame{};
    frame.timestamp_us = now_us;
    frame.can_id = can_id;
    frame.dlc = dlc;
    frame.extended_id = extended_id;
    frame.rtr = rtr;
    if (data != nullptr) {
        const size_t n = (dlc <= 8U) ? static_cast<size_t>(dlc) : 8U;
        std::memcpy(frame.data.data(), data, n);
    }
    eng->on_can_frame(frame, now_us);
    sync_events(ctx, eng);
}

int core_ids_ingest_wire(core_ids_ctx_t* ctx,
                         const uint8_t* raw,
                         size_t len,
                         uint64_t now_us) {
    ids::IdsEngine* eng = as_engine(ctx);
    if (eng == nullptr || raw == nullptr) {
        return static_cast<int>(ids::wire::DecodeStatus::kTooShort);
    }
    const ids::wire::DecodeStatus st = eng->ingest_wire_frame(raw, len, now_us, nullptr);
    sync_events(ctx, eng);
    return static_cast<int>(st);
}

void core_ids_tick(core_ids_ctx_t* ctx, uint64_t now_us) {
    ids::IdsEngine* eng = as_engine(ctx);
    if (eng == nullptr) {
        return;
    }
    eng->tick(now_us);
    sync_events(ctx, eng);
}

bool core_ids_filter_drive(const core_ids_ctx_t* ctx,
                           float in_vx,
                           float in_wz,
                           float* out_vx,
                           float* out_wz) {
    const ids::IdsEngine* eng = as_engine_const(ctx);
    if (eng == nullptr) {
        if (out_vx != nullptr) {
            *out_vx = 0.0F;
        }
        if (out_wz != nullptr) {
            *out_wz = 0.0F;
        }
        return false;
    }
    ids::TelemetryCommand raw{};
    raw.linear_x = in_vx;
    raw.angular_z = in_wz;
    const ids::TelemetryCommand filtered = eng->filter_actuator_command(raw);
    if (out_vx != nullptr) {
        *out_vx = filtered.linear_x;
    }
    if (out_wz != nullptr) {
        *out_wz = filtered.angular_z;
    }
    return eng->sto_allow_actuators();
}

bool core_ids_sto_allow(const core_ids_ctx_t* ctx) {
    const ids::IdsEngine* eng = as_engine_const(ctx);
    return (eng != nullptr) ? eng->sto_allow_actuators() : false;
}

core_ids_state_t core_ids_state(const core_ids_ctx_t* ctx) {
    const ids::IdsEngine* eng = as_engine_const(ctx);
    if (eng == nullptr) {
        return CORE_IDS_STATE_INIT;
    }
    return static_cast<core_ids_state_t>(eng->state());
}

bool core_ids_intrusion_active(const core_ids_ctx_t* ctx) {
    const core_ids_state_t st = core_ids_state(ctx);
    return st == CORE_IDS_STATE_SAFE_STOP || st == CORE_IDS_STATE_FAULT_LOCK;
}

core_ids_attack_t core_ids_last_attack(const core_ids_ctx_t* ctx) {
    if (ctx == nullptr || ctx->magic != kCtxMagic) {
        return CORE_IDS_ATTACK_NONE;
    }
    return static_cast<core_ids_attack_t>(ctx->last_attack);
}

uint64_t core_ids_alert_count(core_ids_ctx_t* ctx) {
    ids::IdsEngine* eng = as_engine(ctx);
    return (eng != nullptr) ? eng->snapshot(0ULL).total_alerts : 0ULL;
}

void core_ids_snapshot(core_ids_ctx_t* ctx,
                       uint64_t now_us,
                       core_ids_snapshot_t* out) {
    if (out == nullptr) {
        return;
    }
    *out = core_ids_snapshot_t{};
    ids::IdsEngine* eng = as_engine(ctx);
    if (eng == nullptr) {
        return;
    }
    const ids::EngineSnapshot snap = eng->snapshot(now_us);
    out->state = static_cast<core_ids_state_t>(snap.state);
    out->sto_allow_actuators = snap.sto_allow_actuators;
    out->intrusion_active =
        (snap.state == ids::IdsState::kSafeStop || snap.state == ids::IdsState::kFaultLock);
    out->last_attack = static_cast<core_ids_attack_t>(ctx->last_attack);
    out->cmd_rate_hz = snap.cmd_rate_hz;
    out->can_rate_hz = snap.can_rate_hz;
    out->last_chi2_score = snap.last_chi2_score;
    out->last_cusum_score = snap.last_cusum_score;
    out->total_alerts = snap.total_alerts;
    out->total_wire_rejected = snap.total_wire_rejected;
}

bool core_ids_pop_audit_line(core_ids_ctx_t* ctx,
                             char* out_buf,
                             size_t out_cap) {
    ids::IdsEngine* eng = as_engine(ctx);
    if (eng == nullptr || out_buf == nullptr || out_cap == 0U) {
        return false;
    }
    ids::AuditRecord rec{};
    if (!eng->audit_ledger().pop_pending(rec)) {
        return false;
    }
    return rec.format_line(out_buf, out_cap) > 0U;
}

const char* core_ids_state_name(core_ids_state_t state) {
    return ids::to_string(static_cast<ids::IdsState>(state));
}

const char* core_ids_attack_name(core_ids_attack_t attack) {
    return ids::to_string(static_cast<ids::AttackType>(attack));
}

} // extern "C"
