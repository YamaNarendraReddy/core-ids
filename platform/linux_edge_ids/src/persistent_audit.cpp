#include "ids_edge/persistent_audit.hpp"
#include "ids_embedded/sha256_hmac.hpp"

#include <array>
#include <fstream>

namespace ids_edge {

PersistentAuditLog::PersistentAuditLog(std::string path,
                                       const std::array<uint8_t, ids::kHmacKeyBytes>& key) noexcept
    : path_(std::move(path)), key_(key) {}

PersistentAuditLog::~PersistentAuditLog() noexcept {
    if (attached_ledger_ != nullptr) {
        attached_ledger_->set_sink(nullptr, nullptr);
    }
    if (stream_.is_open()) {
        stream_.flush();
        stream_.close();
    }
}

void PersistentAuditLog::sink_trampoline(const ids::AuditRecord& rec, void* ctx) noexcept {
    auto* self = static_cast<PersistentAuditLog*>(ctx);
    if (self != nullptr) {
        (void)self->append_record(rec);
    }
}

bool PersistentAuditLog::verify_file(const std::string& path,
                                     const std::array<uint8_t, ids::kHmacKeyBytes>& key,
                                     uint64_t& out_count,
                                     std::string& out_error) {
    out_count = 0ULL;
    out_error.clear();

    std::ifstream in(path);
    if (!in.is_open()) {
        out_error = "Could not open audit file: " + path;
        return false;
    }

    std::array<uint8_t, ids::kSha256DigestBytes> expected_prev{};
    std::string line;
    uint64_t expected_idx = 0ULL;

    while (std::getline(in, line)) {
        if (line.empty()) {
            continue;
        }
        uint64_t idx = 0U;
        uint32_t epoch = 0U;
        std::array<uint8_t, ids::kSha256DigestBytes> line_hmac{};
        if (!ids::AuditLedgerEngine::verify_line(
                line.c_str(), line.size(), key, expected_idx, expected_prev, idx, epoch, line_hmac)) {
            out_error = "HMAC/chain verification failed at index " + std::to_string(expected_idx);
            return false;
        }
        expected_prev = line_hmac;
        ++expected_idx;
        ++out_count;
    }
    return true;
}

bool PersistentAuditLog::open_and_seed(ids::AuditLedgerEngine& ledger, uint32_t& out_next_epoch) {
    out_next_epoch = 1U;
    std::array<uint8_t, ids::kSha256DigestBytes> last_hmac{};
    uint64_t next_idx = 0ULL;
    uint32_t max_epoch = 0U;

    {
        std::ifstream in(path_);
        if (in.is_open()) {
            std::string line;
            while (std::getline(in, line)) {
                if (line.empty()) {
                    continue;
                }
                uint64_t idx = 0U;
                uint32_t epoch = 0U;
                std::array<uint8_t, ids::kSha256DigestBytes> cur_hmac{};
                if (!ids::AuditLedgerEngine::verify_line(
                        line.c_str(), line.size(), key_, next_idx, last_hmac, idx, epoch, cur_hmac)) {
                    return false; // Refuse to append onto a tampered audit ledger
                }
                last_hmac = cur_hmac;
                ++next_idx;
                if (epoch > max_epoch) {
                    max_epoch = epoch;
                }
            }
        }
    }

    out_next_epoch = max_epoch + 1U;
    ledger.seed_tail(next_idx, out_next_epoch, last_hmac);
    stream_.open(path_, std::ios::out | std::ios::app);
    if (!stream_.is_open()) {
        return false;
    }
    attached_ledger_ = &ledger;
    ledger.set_sink(&PersistentAuditLog::sink_trampoline, this);
    return true;
}

bool PersistentAuditLog::append_record(const ids::AuditRecord& rec) {
    if (!stream_.is_open()) {
        return false;
    }
    std::array<char, 512> line{};
    const size_t n = rec.format_line(line.data(), line.size());
    if (n == 0U) {
        return false;
    }
    stream_.write(line.data(), static_cast<std::streamsize>(n));
    stream_.flush();
    return stream_.good();
}

} // namespace ids_edge
