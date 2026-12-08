// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_edge/persistent_audit.hpp"
#include "ids_embedded/types.hpp"

#include <iostream>
#include <string>

int main(int argc, char** argv) {
    std::string path = "ids_audit.log";
    std::string key_file;
    bool strict = false;
    bool path_set = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--key-file" && i + 1 < argc) {
            key_file = argv[++i];
        } else if (arg == "--strict-keys") {
            strict = true;
        } else if (arg == "--help" || arg == "-h") {
            std::cout << "Usage: " << argv[0] << " [--key-file <path>] [--strict-keys] <audit.log>\n";
            return 0;
        } else if (!path_set) {
            path = arg;
            path_set = true;
        }
    }

    ids::IdsConfig cfg{};
    std::string key_src;
    std::string key_err;
    if (!ids_edge::load_configured_master_key(key_file, cfg, strict, key_src, key_err)) {
        std::cerr << "[FAIL] Key provisioning error: " << key_err << "\n";
        return 1;
    }

    uint64_t count = 0U;
    std::string err;

    std::cout << "=======================================================\n"
              << "   IDS KEYED HMAC-SHA256 AUDIT LEDGER VERIFIER\n"
              << "=======================================================\n"
              << "Ledger file: " << path << " (key=" << key_src << ")\n";

    if (!ids_edge::PersistentAuditLog::verify_file(path, cfg.effective_audit_key(), count, err)) {
        std::cerr << "[FAIL] Integrity check failed: " << err << "\n";
        return 1;
    }

    std::cout << "[PASS] Verified " << count
              << " HMAC-SHA256 chained audit records (unbroken & authentic).\n";
    return 0;
}
