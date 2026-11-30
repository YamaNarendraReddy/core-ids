// =============================================================================
// verify_audit_log.cpp
// Forensic verification utility: audits the cryptographic chain in ids_audit.log
// and detects if any entry was altered, deleted, or injected.
// =============================================================================

#include "ids_core/sha256.hpp"
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    std::string path = "ids_audit.log";
    if (argc >= 2) path = argv[1];

    std::ifstream file(path);
    if (!file.is_open()) {
        std::cerr << "Error: Could not open audit log: " << path << "\n";
        return 1;
    }

    std::cout << "\n=======================================================\n";
    std::cout << "   IDS CRYPTOGRAPHIC AUDIT LOG INTEGRITY VERIFIER    \n";
    std::cout << "=======================================================\n";
    std::cout << "Auditing ledger file: " << path << "\n\n";

    std::string line;
    std::string expected_prev_hash = "0000000000000000000000000000000000000000000000000000000000000000";
    size_t line_number = 0;
    bool tamper_found = false;

    while (std::getline(file, line)) {
        if (line.empty()) continue;
        line_number++;

        // Parse line: INDEX:x TIME:t DATA:{...} PREV:p HASH:h
        size_t idx_pos  = line.find("INDEX:");
        size_t time_pos = line.find(" TIME:");
        size_t data_pos = line.find(" DATA:");
        size_t prev_pos = line.find(" PREV:");
        size_t hash_pos = line.find(" HASH:");

        if (idx_pos == std::string::npos || time_pos == std::string::npos ||
            data_pos == std::string::npos || prev_pos == std::string::npos ||
            hash_pos == std::string::npos) {
            std::cerr << "❌ [CORRUPT FORMAT] Line " << line_number << " does not match schema.\n";
            tamper_found = true;
            break;
        }

        std::string idx_str  = line.substr(idx_pos + 6, time_pos - (idx_pos + 6));
        std::string time_str = line.substr(time_pos + 6, data_pos - (time_pos + 6));
        std::string data_str = line.substr(data_pos + 6, prev_pos - (data_pos + 6));
        std::string prev_str = line.substr(prev_pos + 6, hash_pos - (prev_pos + 6));
        std::string hash_str = line.substr(hash_pos + 6);

        // Check 1: Chain link integrity
        if (prev_str != expected_prev_hash) {
            std::cerr << "❌ [CHAIN BREAK] Line " << line_number << " (Index " << idx_str << ")\n";
            std::cerr << "   Stored Previous Hash: " << prev_str << "\n";
            std::cerr << "   Expected Link Hash:   " << expected_prev_hash << "\n";
            tamper_found = true;
            break;
        }

        // Check 2: Content hash integrity
        std::string payload = idx_str + "|" + time_str + "|" + data_str + "|" + prev_str;
        std::string recalc_hash = ids_crypto::SHA256::hash(payload);

        if (recalc_hash != hash_str) {
            std::cerr << "❌ [TAMPER DETECTED] Line " << line_number << " (Index " << idx_str << ")\n";
            std::cerr << "   Data has been tampered with or modified!\n";
            std::cerr << "   Stored Hash:     " << hash_str << "\n";
            std::cerr << "   Calculated Hash: " << recalc_hash << "\n";
            tamper_found = true;
            break;
        }

        expected_prev_hash = hash_str;
    }

    if (!tamper_found && line_number > 0) {
        std::cout << "✅ [AUDIT SUCCESS] All " << line_number << " security events verified successfully.\n";
        std::cout << "   Cryptographic chain is unbroken and 100% tamper-evident.\n\n";
        return 0;
    } else if (line_number == 0) {
        std::cout << "ℹ️ [INFO] Audit log is currently empty.\n\n";
        return 0;
    } else {
        std::cerr << "\n🚨 ALERT: Log integrity compromised! Forensic evidence indicates tampering.\n\n";
        return 1;
    }
}
