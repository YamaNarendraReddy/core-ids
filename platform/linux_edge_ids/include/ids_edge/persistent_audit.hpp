#ifndef IDS_EDGE_PERSISTENT_AUDIT_HPP
#define IDS_EDGE_PERSISTENT_AUDIT_HPP

#include "ids_embedded/audit_ledger.hpp"
#include "ids_embedded/types.hpp"

#include <array>
#include <cstdint>
#include <fstream>
#include <string>

namespace ids_edge {

class PersistentAuditLog {
public:
    explicit PersistentAuditLog(std::string path,
                                const std::array<uint8_t, ids::kHmacKeyBytes>& key) noexcept;
    ~PersistentAuditLog() noexcept;

    // Opens audit log, verifies existing chain tail, and seeds ledger for seamless continuation.
    [[nodiscard]] bool open_and_seed(ids::AuditLedgerEngine& ledger, uint32_t& out_next_epoch);

    [[nodiscard]] bool append_record(const ids::AuditRecord& rec);

    // Verifies entire audit file; returns verified count (and -1 on integrity error).
    [[nodiscard]] static bool verify_file(const std::string& path,
                                          const std::array<uint8_t, ids::kHmacKeyBytes>& key,
                                          uint64_t& out_count,
                                          std::string& out_error);

private:
    static void sink_trampoline(const ids::AuditRecord& rec, void* ctx) noexcept;

    std::string path_;
    std::array<uint8_t, ids::kHmacKeyBytes> key_{};
    std::ofstream stream_;
    ids::AuditLedgerEngine* attached_ledger_{nullptr};
};

} // namespace ids_edge

#endif // IDS_EDGE_PERSISTENT_AUDIT_HPP
