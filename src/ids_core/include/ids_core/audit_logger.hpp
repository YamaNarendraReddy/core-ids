#ifndef IDS_CORE_AUDIT_LOGGER_HPP
#define IDS_CORE_AUDIT_LOGGER_HPP

#include "ids_core/sha256.hpp"
#include <string>
#include <fstream>
#include <mutex>
#include <iostream>

namespace ids_security {

class CryptographicAuditLedger {
public:
    explicit CryptographicAuditLedger(const std::string& log_file_path = "ids_audit.log")
        : log_path_(log_file_path), current_index_(0),
          prev_hash_("0000000000000000000000000000000000000000000000000000000000000000")
    {
        file_stream_.open(log_path_, std::ios::out | std::ios::app);
    }

    ~CryptographicAuditLedger() {
        if (file_stream_.is_open()) {
            file_stream_.close();
        }
    }

    // Appends a tamper-proof block to the ledger
    std::string appendEvent(long long timestamp_ms, const std::string& event_json) {
        std::lock_guard<std::mutex> lock(mutex_);

        std::string payload = std::to_string(current_index_) + "|" +
                              std::to_string(timestamp_ms) + "|" +
                              event_json + "|" +
                              prev_hash_;

        std::string current_hash = ids_crypto::SHA256::hash(payload);

        if (file_stream_.is_open()) {
            file_stream_ << "INDEX:" << current_index_ << " "
                         << "TIME:" << timestamp_ms << " "
                         << "DATA:" << event_json << " "
                         << "PREV:" << prev_hash_ << " "
                         << "HASH:" << current_hash << "\n";
            file_stream_.flush();
        }

        prev_hash_ = current_hash;
        current_index_++;
        return current_hash;
    }

private:
    std::string log_path_;
    size_t current_index_;
    std::string prev_hash_;
    std::ofstream file_stream_;
    std::mutex mutex_;
};

} // namespace ids_security

#endif // IDS_CORE_AUDIT_LOGGER_HPP
