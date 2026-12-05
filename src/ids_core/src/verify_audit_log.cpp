#include "ids_edge/persistent_audit.hpp"
#include "ids_embedded/types.hpp"

#include <iostream>
#include <string>

int main(int argc, char** argv) {
    const std::string path = (argc >= 2) ? argv[1] : "ids_audit.log";
    const ids::IdsConfig cfg{};
    uint64_t count = 0U;
    std::string err;

    std::cout << "=======================================================\n"
              << "   IDS KEYED HMAC-SHA256 AUDIT LEDGER VERIFIER\n"
              << "=======================================================\n"
              << "Ledger file: " << path << "\n";

    if (!ids_edge::PersistentAuditLog::verify_file(path, cfg.hmac_key, count, err)) {
        std::cerr << "[FAIL] Integrity check failed: " << err << "\n";
        return 1;
    }

    std::cout << "[PASS] Verified " << count
              << " HMAC-SHA256 chained audit records (unbroken & authentic).\n";
    return 0;
}
