// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef IDS_EMBEDDED_AUDIT_LEDGER_HPP
#define IDS_EMBEDDED_AUDIT_LEDGER_HPP

#include "ids_embedded/ring_buffer.hpp"
#include "ids_embedded/sha256_hmac.hpp"
#include "ids_embedded/types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace ids {

struct AuditRecord {
    uint64_t index{0U};
    uint32_t boot_epoch{0U};
    uint64_t timestamp_us{0U};
    DetectionEvent event{};
    std::array<uint8_t, kSha256DigestBytes> prev_hmac{};
    std::array<uint8_t, kSha256DigestBytes> hmac{};

    // Formats record as a single tamper-evident ASCII log line (returns length excluding NUL).
    [[nodiscard]] size_t format_line(char* out, size_t cap) const noexcept;
};

class AuditLedgerEngine {
public:
#ifndef IDS_AUDIT_RING_CAP
#if defined(ESP_PLATFORM) || defined(ARDUINO)
#define IDS_AUDIT_RING_CAP 8U
#else
#define IDS_AUDIT_RING_CAP 64U
#endif
#endif
    static constexpr size_t kRingCapacity = static_cast<size_t>(IDS_AUDIT_RING_CAP);
    using AuditSinkFn = void (*)(const AuditRecord&, void*) noexcept;

    explicit AuditLedgerEngine(const std::array<uint8_t, kHmacKeyBytes>& key,
                               uint32_t boot_epoch = 1U) noexcept;

    void set_key(const std::array<uint8_t, kHmacKeyBytes>& key) noexcept {
        key_ = key;
        prepared_key_.init(key_.data(), key_.size());
    }
    void set_sink(AuditSinkFn fn, void* ctx) noexcept {
        sink_fn_ = fn;
        sink_ctx_ = ctx;
    }

    // Continue an existing persisted chain cleanly across restarts.
    void seed_tail(uint64_t next_index,
                   uint32_t boot_epoch,
                   const std::array<uint8_t, kSha256DigestBytes>& last_hmac) noexcept;

    void reset(uint32_t boot_epoch = 1U) noexcept;

    [[nodiscard]] AuditRecord append(const DetectionEvent& event) noexcept;
    [[nodiscard]] bool pop_pending(AuditRecord& out) noexcept { return pending_.pop(out); }
    [[nodiscard]] size_t pending_count() const noexcept { return pending_.size(); }

    [[nodiscard]] uint64_t next_index() const noexcept { return next_index_; }
    [[nodiscard]] uint32_t boot_epoch() const noexcept { return boot_epoch_; }
    [[nodiscard]] const std::array<uint8_t, kSha256DigestBytes>& last_hmac() const noexcept {
        return prev_hmac_;
    }

    // Verifies a single serialized ASCII audit log line against expected prev_hmac and HMAC key.
    [[nodiscard]] static bool verify_line(const char* line,
                                          size_t len,
                                          const std::array<uint8_t, kHmacKeyBytes>& key,
                                          uint64_t expected_index,
                                          const std::array<uint8_t, kSha256DigestBytes>& expected_prev_hmac,
                                          uint64_t& out_index,
                                          uint32_t& out_epoch,
                                          std::array<uint8_t, kSha256DigestBytes>& out_hmac) noexcept;

private:
    static void compute_record_hmac(const AuditRecord& rec,
                                    const crypto::PreparedHmacKey& prepared_key,
                                    std::array<uint8_t, kSha256DigestBytes>& out_hmac) noexcept;

    std::array<uint8_t, kHmacKeyBytes> key_{};
    crypto::PreparedHmacKey prepared_key_{};
    uint64_t next_index_{0U};
    uint32_t boot_epoch_{1U};
    std::array<uint8_t, kSha256DigestBytes> prev_hmac_{};
    FixedRingBuffer<AuditRecord, kRingCapacity> pending_{};
    AuditSinkFn sink_fn_{nullptr};
    void* sink_ctx_{nullptr};
};

} // namespace ids

#endif // IDS_EMBEDDED_AUDIT_LEDGER_HPP
