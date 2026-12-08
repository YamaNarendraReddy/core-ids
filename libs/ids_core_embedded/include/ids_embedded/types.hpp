// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef IDS_EMBEDDED_TYPES_HPP
#define IDS_EMBEDDED_TYPES_HPP

#include <array>
#include <cstddef>
#include <cstdint>

namespace ids {

inline constexpr size_t kMaxDetailLen = 96U;
inline constexpr size_t kHmacKeyBytes = 32U;
inline constexpr size_t kSha256DigestBytes = 32U;
inline constexpr size_t kWireTruncHmacBytes = 16U;

enum class PlatformKind : uint8_t {
    kGroundAgv = 0U,
    kUav = 1U
};

enum class IdsState : uint8_t {
    kInit = 0U,
    kMonitoring = 1U,
    kDegraded = 2U,
    kSafeStop = 3U,
    kFaultLock = 4U
};

enum class AttackType : uint8_t {
    kNone = 0U,
    kDosRate = 1U,
    kRogueBounds = 2U,
    kSemanticMismatch = 3U,
    kKalmanChiSq = 4U,
    kCusumDrift = 5U,
    kSensorSpoof = 6U,
    kImuDestabilized = 7U,
    kCanFlood = 8U,
    kCanUnauthorizedId = 9U,
    kCanDlcMismatch = 10U,
    kCanTimingAnomaly = 11U,
    kWireAuthFailure = 12U,
    kWireReplay = 13U,
    kWatchdogTimeout = 14U,
    kRoguePublisher = 15U,
    kNetworkSynFlood = 16U,
    kHardwareFault = 17U
};

enum class Severity : uint8_t {
    kInfo = 0U,
    kWarning = 1U,
    kCritical = 2U
};

enum class DetectionTier : uint8_t {
    kTier0NetworkBus = 0U,
    kTier1Deterministic = 1U,
    kTier2StatisticalPhysics = 2U,
    kTier3HardwareSafety = 3U
};

struct TelemetryCommand {
    uint64_t timestamp_us{0U};
    float linear_x{0.0F};
    float linear_y{0.0F};
    float linear_z{0.0F};
    float angular_x{0.0F};
    float angular_y{0.0F};
    float angular_z{0.0F};
};

struct OdometrySample {
    uint64_t timestamp_us{0U};
    float linear_x{0.0F};
    float linear_y{0.0F};
    float linear_z{0.0F};
    float angular_z{0.0F};
};

struct ImuSample {
    uint64_t timestamp_us{0U};
    float angular_vel_x{0.0F};
    float angular_vel_y{0.0F};
    float angular_vel_z{0.0F};
    float accel_x{0.0F};
    float accel_y{0.0F};
    float accel_z{9.81F};
    float roll_rad{0.0F};
    float pitch_rad{0.0F};
};

struct CanFrame {
    uint64_t timestamp_us{0U};
    uint32_t can_id{0U};
    uint8_t dlc{0U};
    bool extended_id{false};
    bool rtr{false};
    std::array<uint8_t, 8> data{};
};

struct DetectionEvent {
    uint64_t timestamp_us{0U};
    AttackType attack_type{AttackType::kNone};
    DetectionTier tier{DetectionTier::kTier1Deterministic};
    Severity severity{Severity::kInfo};
    float confidence{0.0F};
    float metric_value{0.0F};
    float threshold{0.0F};
    std::array<char, 32> source{};
    std::array<char, kMaxDetailLen> detail{};
};

inline constexpr std::array<uint8_t, kHmacKeyBytes> kDefaultDevHmacKey{
    0x49U, 0x44U, 0x53U, 0x2DU, 0x4BU, 0x45U, 0x59U, 0x2DU,
    0x32U, 0x30U, 0x32U, 0x36U, 0x2DU, 0x50U, 0x52U, 0x4FU,
    0x44U, 0x2DU, 0x4AU, 0x50U, 0x2DU, 0x52U, 0x4FU, 0x42U,
    0x4FU, 0x54U, 0x49U, 0x43U, 0x53U, 0x2DU, 0x30U, 0x31U};

struct IdsConfig {
    PlatformKind platform{PlatformKind::kGroundAgv};
    uint32_t dos_rate_hz{100U};
    uint32_t can_max_rate_hz{500U};
    float max_linear_vel_mps{1.0F};
    float max_angular_vel_rps{2.5F};
    float max_climb_rate_mps{2.5F};
    float max_tilt_rad{0.61F};
    float max_gyro_norm_rps{4.5F};
    float actuator_tau_sec{0.18F};
    float kalman_chi2_threshold{11.34F}; // chi-square df=3, p=0.01
    float cusum_slack{0.15F};
    float cusum_threshold{1.8F};
    float semantic_vel_tolerance_mps{0.45F};
    float scan_jump_margin_m{2.5F};
    float scan_jump_ratio_threshold{0.25F};
    uint64_t heartbeat_timeout_us{1500000U}; // 1.5s fail-closed watchdog
    bool auto_mitigate{true};
    bool require_heartbeat{false};
    bool allow_default_dev_key{true};
    bool has_separate_audit_key{false};
    bool encrypt_wire_tx{false};
    bool require_wire_aead{false};
    // Security: bad-HMAC frames are counted but do NOT stop the system
    // until this many failures occur within wire_auth_window_us.
    uint32_t wire_auth_fail_threshold{8U};
    uint64_t wire_auth_window_us{5000000ULL};
    // Development/simulation fallback key; call apply_master_key() from NVS/keyfile in production.
    std::array<uint8_t, kHmacKeyBytes> hmac_key{kDefaultDevHmacKey};
    std::array<uint8_t, kHmacKeyBytes> audit_hmac_key{};
    std::array<uint8_t, kHmacKeyBytes> aead_key{kDefaultDevHmacKey};

    [[nodiscard]] bool using_default_key() const noexcept {
        return hmac_key == kDefaultDevHmacKey;
    }

    [[nodiscard]] const std::array<uint8_t, kHmacKeyBytes>& effective_audit_key() const noexcept {
        return has_separate_audit_key ? audit_hmac_key : hmac_key;
    }

    [[nodiscard]] const std::array<uint8_t, kHmacKeyBytes>& effective_aead_key() const noexcept {
        return aead_key;
    }

    void apply_master_key(const std::array<uint8_t, kHmacKeyBytes>& master_key) noexcept;
};

struct EngineSnapshot {
    IdsState state{IdsState::kInit};
    bool sto_allow_actuators{false};
    uint32_t cmd_rate_hz{0U};
    uint32_t scan_rate_hz{0U};
    uint32_t odom_rate_hz{0U};
    uint32_t can_rate_hz{0U};
    float cmd_iat_variance{0.0F};
    float last_chi2_score{0.0F};
    float last_cusum_score{0.0F};
    uint64_t total_alerts{0U};
    uint64_t total_wire_rejected{0U};
};

[[nodiscard]] const char* to_string(IdsState state) noexcept;
[[nodiscard]] const char* to_string(AttackType type) noexcept;
[[nodiscard]] const char* to_string(Severity sev) noexcept;
[[nodiscard]] const char* to_string(PlatformKind kind) noexcept;

void copy_cstr(char* dst, size_t dst_size, const char* src) noexcept;

} // namespace ids

#endif // IDS_EMBEDDED_TYPES_HPP
