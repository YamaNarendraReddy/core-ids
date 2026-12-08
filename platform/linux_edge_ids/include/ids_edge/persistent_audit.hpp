// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef IDS_EDGE_PERSISTENT_AUDIT_HPP
#define IDS_EDGE_PERSISTENT_AUDIT_HPP

#include "ids_embedded/audit_ledger.hpp"
#include "ids_embedded/types.hpp"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>

namespace ids_edge {

// Loads a 32-byte raw or 64-hex master HMAC key from file, IDS_HMAC_KEY_FILE, or IDS_HMAC_KEY_HEX,
// and applies HKDF domain-separated wire/audit keys onto cfg. Returns false only on malformed input
// or when require_strict is true and no provisioned key was supplied.
[[nodiscard]] bool load_configured_master_key(const std::string& key_file_path,
                                              ids::IdsConfig& cfg,
                                              bool require_strict,
                                              std::string& out_source_desc,
                                              std::string& out_error);

class PersistentAuditLog {
public:
    explicit PersistentAuditLog(std::string path,
                                const std::array<uint8_t, ids::kHmacKeyBytes>& key) noexcept;
    ~PersistentAuditLog() noexcept;

    PersistentAuditLog(const PersistentAuditLog&) = delete;
    PersistentAuditLog& operator=(const PersistentAuditLog&) = delete;

    // Opens audit log, verifies existing chain tail, seeds ledger, and attaches async writer sink.
    [[nodiscard]] bool open_and_seed(ids::AuditLedgerEngine& ledger, uint32_t& out_next_epoch);

    [[nodiscard]] bool append_record(const ids::AuditRecord& rec);

    // Blocks until all queued records have been written and flushed to storage.
    void flush() noexcept;

    // Verifies entire audit file; returns verified count.
    [[nodiscard]] static bool verify_file(const std::string& path,
                                          const std::array<uint8_t, ids::kHmacKeyBytes>& key,
                                          uint64_t& out_count,
                                          std::string& out_error);

private:
    static constexpr size_t kMaxAsyncQueueDepth = 512U;
    static void sink_trampoline(const ids::AuditRecord& rec, void* ctx) noexcept;
    void enqueue_record(const ids::AuditRecord& rec) noexcept;
    void writer_loop() noexcept;
    bool write_line_unlocked(const ids::AuditRecord& rec) noexcept;
    // Persists (next_index, tail_hmac) to <path>.ckpt so a later tail
    // truncation cannot silently pass verification. Caller holds io_mutex_.
    void write_checkpoint_unlocked() noexcept;
    [[nodiscard]] std::string checkpoint_path() const { return path_ + ".ckpt"; }

    std::string path_;
    std::array<uint8_t, ids::kHmacKeyBytes> key_{};
    int fd_{-1};
    ids::AuditLedgerEngine* attached_ledger_{nullptr};
    // Last durable record boundary (index of next record + HMAC of last record).
    uint64_t last_written_idx_{0U};
    std::array<uint8_t, ids::kSha256DigestBytes> last_written_hmac_{};

    std::mutex io_mutex_;
    std::mutex queue_mutex_;
    std::condition_variable queue_cv_;
    std::condition_variable drained_cv_;
    std::deque<ids::AuditRecord> pending_queue_;
    bool stop_writer_{false};
    bool flushing_{false};
    std::thread writer_thread_;
};

} // namespace ids_edge

#endif // IDS_EDGE_PERSISTENT_AUDIT_HPP
