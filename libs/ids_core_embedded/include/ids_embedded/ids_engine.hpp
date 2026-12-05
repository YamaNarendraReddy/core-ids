#ifndef IDS_EMBEDDED_IDS_ENGINE_HPP
#define IDS_EMBEDDED_IDS_ENGINE_HPP

#include "ids_embedded/audit_ledger.hpp"
#include "ids_embedded/can_guard.hpp"
#include "ids_embedded/detectors.hpp"
#include "ids_embedded/ring_buffer.hpp"
#include "ids_embedded/types.hpp"
#include "ids_embedded/wire_protocol.hpp"

#include <cstddef>
#include <cstdint>

namespace ids {

class IdsEngine {
public:
    static constexpr size_t kEventQueueCap = 24U;

    explicit IdsEngine(const IdsConfig& cfg = IdsConfig{}, uint32_t boot_epoch = 1U) noexcept;

    void reset(uint32_t boot_epoch = 1U) noexcept;
    void configure(const IdsConfig& cfg) noexcept;

    void arm(uint64_t now_us) noexcept;
    void trigger_estop(uint64_t now_us, const char* reason = "Operator/HW E-STOP") noexcept;
    void trigger_security_estop(uint64_t now_us,
                                AttackType attack_type,
                                DetectionTier tier,
                                const char* source,
                                const char* detail) noexcept;
    [[nodiscard]] bool rearm(uint64_t now_us, bool authorized) noexcept;

    // Input ingestion paths (zero heap, O(1) except scan loop bounded by kMaxRays)
    void on_command(const TelemetryCommand& cmd, uint64_t now_us) noexcept;
    void on_odometry(const OdometrySample& odom, uint64_t now_us) noexcept;
    void on_imu(const ImuSample& imu, uint64_t now_us) noexcept;
    void on_scan_ranges(const float* ranges,
                        size_t count,
                        float range_min,
                        float range_max,
                        uint64_t now_us) noexcept;
    void on_can_frame(const CanFrame& frame, uint64_t now_us) noexcept;
    void on_heartbeat(uint64_t now_us) noexcept;

    // Ingests authenticated binary wire packet; updates internal state or accepts remote control.
    [[nodiscard]] wire::DecodeStatus ingest_wire_frame(const uint8_t* raw,
                                                       size_t raw_len,
                                                       uint64_t now_us,
                                                       wire::WireFrame* out_decoded = nullptr) noexcept;

    // Periodic analysis + watchdog tick (recommended 20Hz-1kHz).
    void tick(uint64_t now_us) noexcept;

    // Safety Gate multiplexer: passes cmd through ONLY if STO allows actuators and bounds hold.
    [[nodiscard]] TelemetryCommand filter_actuator_command(const TelemetryCommand& raw_cmd) const noexcept;
    [[nodiscard]] bool sto_allow_actuators() const noexcept;
    [[nodiscard]] IdsState state() const noexcept { return state_; }
    [[nodiscard]] EngineSnapshot snapshot(uint64_t now_us) noexcept;

    [[nodiscard]] bool pop_event(DetectionEvent& out) noexcept { return event_queue_.pop(out); }
    [[nodiscard]] AuditLedgerEngine& audit_ledger() noexcept { return audit_; }
    [[nodiscard]] CanBusGuard& can_guard() noexcept { return can_guard_; }
    [[nodiscard]] const IdsConfig& config() const noexcept { return cfg_; }

private:
    void raise_event(const DetectionEvent& ev) noexcept;

    IdsConfig cfg_{};
    IdsState state_{IdsState::kInit};
    bool armed_{false};

    RateWindowTracker<256U> cmd_tracker_{1000000ULL};
    RateWindowTracker<256U> scan_tracker_{1000000ULL};
    RateWindowTracker<256U> odom_tracker_{1000000ULL};

    TelemetryCommand last_cmd_{};
    OdometrySample last_odom_{};
    ImuSample last_imu_{};
    bool has_cmd_{false};
    bool has_odom_{false};
    bool has_imu_{false};
    uint64_t last_cmd_us_{0U};
    uint64_t last_odom_us_{0U};
    uint64_t last_heartbeat_us_{0U};
    uint64_t last_analysis_us_{0U};

    KinematicKalmanGuard kalman_{};
    CusumDetector cusum_{};
    RangeConsistencyChecker range_checker_{};
    CanBusGuard can_guard_{};
    wire::ReplayGuard replay_guard_{};
    AuditLedgerEngine audit_;

    FixedRingBuffer<DetectionEvent, kEventQueueCap> event_queue_{};

    float last_chi2_{0.0F};
    float last_cusum_{0.0F};
    uint64_t total_alerts_{0U};
    uint64_t total_wire_rejected_{0U};
};

} // namespace ids

#endif // IDS_EMBEDDED_IDS_ENGINE_HPP
