/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 Yama Narendra Reddy */
/*
 * Kore-IDS Unified Embedded SDK Header (<kore-ids.h>)
 *
 * Works identically across:
 *   - C99 / C11 firmware projects (.c)
 *   - C++20 baremetal / RTOS projects (.cpp)
 *   - ESP-IDF components (EXTRA_COMPONENT_DIRS += libs/ids_core_embedded)
 *   - Arduino IDE & arduino-cli sketches (.ino via library.properties)
 *   - PlatformIO (library.json)
 */

#ifndef KORE_IDS_H
#define KORE_IDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KORE_IDS_VERSION_MAJOR 2
#define KORE_IDS_VERSION_MINOR 1
#define KORE_IDS_VERSION_PATCH 0

#define KORE_IDS_HMAC_KEY_BYTES 32U

/*
 * Static zero-heap backing buffer size for kore_ids_ctx_t (C callers).
 * Uses a compact footprint on ESP32 / Arduino when LiDAR & large audit rings are off.
 */
#ifndef KORE_IDS_CTX_MAX_BYTES
#if (defined(ESP_PLATFORM) || defined(ARDUINO)) && \
    (!defined(IDS_ENABLE_LIDAR) || (IDS_ENABLE_LIDAR == 0)) && \
    (!defined(IDS_AUDIT_RING_CAP) || (IDS_AUDIT_RING_CAP <= 16))
#define KORE_IDS_CTX_MAX_BYTES 12288U
#else
#define KORE_IDS_CTX_MAX_BYTES 32768U
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef enum kore_ids_platform_e {
    KORE_IDS_PLATFORM_GROUND_AGV = 0,
    KORE_IDS_PLATFORM_UAV = 1
} kore_ids_platform_t;

typedef enum kore_ids_state_e {
    KORE_IDS_STATE_INIT = 0,
    KORE_IDS_STATE_MONITORING = 1,
    KORE_IDS_STATE_DEGRADED = 2,
    KORE_IDS_STATE_SAFE_STOP = 3,
    KORE_IDS_STATE_FAULT_LOCK = 4
} kore_ids_state_t;

typedef enum kore_ids_attack_e {
    KORE_IDS_ATTACK_NONE = 0,
    KORE_IDS_ATTACK_DOS_RATE = 1,
    KORE_IDS_ATTACK_ROGUE_BOUNDS = 2,
    KORE_IDS_ATTACK_SEMANTIC_MISMATCH = 3,
    KORE_IDS_ATTACK_KALMAN_CHI_SQ = 4,
    KORE_IDS_ATTACK_CUSUM_DRIFT = 5,
    KORE_IDS_ATTACK_SENSOR_SPOOF = 6,
    KORE_IDS_ATTACK_IMU_DESTABILIZED = 7,
    KORE_IDS_ATTACK_CAN_FLOOD = 8,
    KORE_IDS_ATTACK_CAN_UNAUTHORIZED_ID = 9,
    KORE_IDS_ATTACK_CAN_DLC_MISMATCH = 10,
    KORE_IDS_ATTACK_CAN_TIMING_ANOMALY = 11,
    KORE_IDS_ATTACK_WIRE_AUTH_FAILURE = 12,
    KORE_IDS_ATTACK_WIRE_REPLAY = 13,
    KORE_IDS_ATTACK_WATCHDOG_TIMEOUT = 14,
    KORE_IDS_ATTACK_ROGUE_PUBLISHER = 15,
    KORE_IDS_ATTACK_NETWORK_SYN_FLOOD = 16,
    KORE_IDS_ATTACK_HARDWARE_FAULT = 17
} kore_ids_attack_t;

typedef struct kore_ids_config_s {
    kore_ids_platform_t platform;
    uint32_t dos_rate_hz;
    uint32_t can_max_rate_hz;
    float max_linear_vel_mps;
    float max_angular_vel_rps;
    float max_gyro_norm_rps;
    float kalman_chi2_threshold;
    uint64_t heartbeat_timeout_us;
    bool auto_mitigate;
    bool require_heartbeat;
    bool has_master_key;
    uint8_t master_key[KORE_IDS_HMAC_KEY_BYTES];
} kore_ids_config_t;

typedef struct kore_ids_snapshot_s {
    kore_ids_state_t state;
    bool sto_allow_actuators;
    bool intrusion_active;
    kore_ids_attack_t last_attack;
    uint32_t cmd_rate_hz;
    uint32_t can_rate_hz;
    float last_chi2_score;
    float last_cusum_score;
    uint64_t total_alerts;
    uint64_t total_wire_rejected;
} kore_ids_snapshot_t;

/*
 * Opaque caller-owned static context (zero dynamic allocation).
 * Declare globally or as static storage, then initialize with kore_ids_init().
 */
typedef struct kore_ids_ctx_s {
    uint64_t storage[(KORE_IDS_CTX_MAX_BYTES + 7U) / 8U];
    uint32_t magic;
    uint8_t last_attack;
    uint8_t reserved[3];
} kore_ids_ctx_t;

size_t kore_ids_sizeof_engine(void);
size_t kore_ids_sizeof_ctx(void);

void kore_ids_config_init(kore_ids_config_t* cfg);
bool kore_ids_init(kore_ids_ctx_t* ctx,
                   const kore_ids_config_t* cfg,
                   uint32_t boot_epoch,
                   uint16_t node_id);
void kore_ids_arm(kore_ids_ctx_t* ctx, uint64_t now_us);
void kore_ids_estop(kore_ids_ctx_t* ctx, uint64_t now_us, const char* reason);
bool kore_ids_rearm(kore_ids_ctx_t* ctx, uint64_t now_us, bool authorized);
void kore_ids_load_default_can_rules(kore_ids_ctx_t* ctx);

void kore_ids_heartbeat(kore_ids_ctx_t* ctx, uint64_t now_us);
void kore_ids_drive(kore_ids_ctx_t* ctx,
                    float linear_x_mps,
                    float angular_z_rps,
                    uint64_t now_us);
void kore_ids_odom(kore_ids_ctx_t* ctx,
                   float linear_x_mps,
                   float angular_z_rps,
                   uint64_t now_us);
void kore_ids_imu(kore_ids_ctx_t* ctx,
                  float gyro_z_rps,
                  float roll_rad,
                  float pitch_rad,
                  uint64_t now_us);
void kore_ids_can_frame(kore_ids_ctx_t* ctx,
                        uint32_t can_id,
                        const uint8_t* data,
                        uint8_t dlc,
                        bool extended_id,
                        bool rtr,
                        uint64_t now_us);
int kore_ids_ingest_wire(kore_ids_ctx_t* ctx,
                         const uint8_t* raw,
                         size_t len,
                         uint64_t now_us);
void kore_ids_tick(kore_ids_ctx_t* ctx, uint64_t now_us);

bool kore_ids_filter_drive(const kore_ids_ctx_t* ctx,
                           float in_vx,
                           float in_wz,
                           float* out_vx,
                           float* out_wz);
bool kore_ids_sto_allow(const kore_ids_ctx_t* ctx);
kore_ids_state_t kore_ids_state(const kore_ids_ctx_t* ctx);
bool kore_ids_intrusion_active(const kore_ids_ctx_t* ctx);
kore_ids_attack_t kore_ids_last_attack(const kore_ids_ctx_t* ctx);
uint64_t kore_ids_alert_count(kore_ids_ctx_t* ctx);
void kore_ids_snapshot(kore_ids_ctx_t* ctx,
                       uint64_t now_us,
                       kore_ids_snapshot_t* out);
bool kore_ids_pop_audit_line(kore_ids_ctx_t* ctx,
                             char* out_buf,
                             size_t out_cap);

const char* kore_ids_state_name(kore_ids_state_t state);
const char* kore_ids_attack_name(kore_ids_attack_t attack);

#ifdef __cplusplus
} /* extern "C" */

#include "ids_embedded/ids_engine.hpp"

namespace kore_ids {

// High-level zero-heap C++ / Arduino guard wrapping ids::IdsEngine.
class Guard {
public:
    Guard() noexcept = default;

    void begin(uint64_t now_us,
               const ids::IdsConfig& cfg = ids::IdsConfig{},
               uint32_t boot_epoch = 1U,
               uint16_t node_id = 0x0001U,
               bool load_can_rules = true) noexcept {
        last_attack_ = ids::AttackType::kNone;
        engine_.reset(boot_epoch);
        engine_.set_local_node_id(node_id);
        engine_.configure(cfg);
        if (load_can_rules) {
            ids::load_default_can_rules(engine_.can_guard());
        }
        engine_.arm(now_us);
        drain_events();
    }

    void feed_drive(float linear_x_mps, float angular_z_rps, uint64_t now_us) noexcept {
        ids::TelemetryCommand cmd{};
        cmd.timestamp_us = now_us;
        cmd.linear_x = linear_x_mps;
        cmd.angular_z = angular_z_rps;
        engine_.on_command(cmd, now_us);
        drain_events();
    }

    void feed_odom(float linear_x_mps, float angular_z_rps, uint64_t now_us) noexcept {
        ids::OdometrySample odom{};
        odom.timestamp_us = now_us;
        odom.linear_x = linear_x_mps;
        odom.angular_z = angular_z_rps;
        engine_.on_odometry(odom, now_us);
        drain_events();
    }

    void feed_imu(float gyro_z_rps, float roll_rad, float pitch_rad, uint64_t now_us) noexcept {
        ids::ImuSample imu{};
        imu.timestamp_us = now_us;
        imu.angular_vel_z = gyro_z_rps;
        imu.roll_rad = roll_rad;
        imu.pitch_rad = pitch_rad;
        engine_.on_imu(imu, now_us);
        drain_events();
    }

    void feed_can(uint32_t can_id,
                  const uint8_t* data,
                  uint8_t dlc,
                  uint64_t now_us,
                  bool extended_id = false,
                  bool rtr = false) noexcept {
        ids::CanFrame frame{};
        frame.timestamp_us = now_us;
        frame.can_id = can_id;
        frame.dlc = dlc;
        frame.extended_id = extended_id;
        frame.rtr = rtr;
        if (data != nullptr) {
            const size_t n = (dlc <= 8U) ? static_cast<size_t>(dlc) : 8U;
            for (size_t i = 0U; i < n; ++i) {
                frame.data[i] = data[i];
            }
        }
        engine_.on_can_frame(frame, now_us);
        drain_events();
    }

    void heartbeat(uint64_t now_us) noexcept {
        engine_.on_heartbeat(now_us);
        drain_events();
    }

    void step(uint64_t now_us) noexcept {
        engine_.tick(now_us);
        drain_events();
    }

    [[nodiscard]] ids::TelemetryCommand filter_drive(float linear_x_mps,
                                                     float angular_z_rps,
                                                     uint64_t now_us) const noexcept {
        ids::TelemetryCommand raw{};
        raw.timestamp_us = now_us;
        raw.linear_x = linear_x_mps;
        raw.angular_z = angular_z_rps;
        return engine_.filter_actuator_command(raw);
    }

    bool rearm(uint64_t now_us, bool authorized = true) noexcept {
        const bool ok = engine_.rearm(now_us, authorized);
        if (ok) {
            last_attack_ = ids::AttackType::kNone;
        }
        drain_events();
        return ok;
    }

    void estop(uint64_t now_us, const char* reason = "Operator/HW E-STOP") noexcept {
        engine_.trigger_estop(now_us, reason);
        drain_events();
    }

    [[nodiscard]] bool sto_allow() const noexcept { return engine_.sto_allow_actuators(); }

    [[nodiscard]] bool intrusion_active() const noexcept {
        const ids::IdsState st = engine_.state();
        return st == ids::IdsState::kSafeStop || st == ids::IdsState::kFaultLock;
    }

    [[nodiscard]] ids::IdsState state() const noexcept { return engine_.state(); }
    [[nodiscard]] ids::AttackType last_attack() const noexcept { return last_attack_; }
    [[nodiscard]] const char* state_name() const noexcept { return ids::to_string(engine_.state()); }
    [[nodiscard]] const char* last_attack_name() const noexcept { return ids::to_string(last_attack_); }
    [[nodiscard]] ids::EngineSnapshot snapshot(uint64_t now_us) noexcept { return engine_.snapshot(now_us); }

    bool pop_audit_line(char* out_buf, size_t out_cap) noexcept {
        ids::AuditRecord rec{};
        if (!engine_.audit_ledger().pop_pending(rec)) {
            return false;
        }
        return rec.format_line(out_buf, out_cap) > 0U;
    }

    [[nodiscard]] ids::IdsEngine& engine() noexcept { return engine_; }
    [[nodiscard]] const ids::IdsEngine& engine() const noexcept { return engine_; }

private:
    void drain_events() noexcept {
        ids::DetectionEvent ev{};
        while (engine_.pop_event(ev)) {
            if (ev.attack_type != ids::AttackType::kNone) {
                last_attack_ = ev.attack_type;
            }
        }
    }

    ids::IdsEngine engine_{};
    ids::AttackType last_attack_{ids::AttackType::kNone};
};

} // namespace kore_ids

#endif /* __cplusplus */

#endif /* KORE_IDS_H */
