// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_embedded/audit_ledger.hpp"
#include "ids_embedded/sha256_hmac.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace ids {

namespace {

void sanitize_field(const char* src, char* dst, size_t cap) noexcept {
    if (cap == 0U) {
        return;
    }
    if (src == nullptr) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0U;
    for (; i + 1U < cap && src[i] != '\0'; ++i) {
        char c = src[i];
        if (c == '\n' || c == '\r' || c == '|') {
            c = ' ';
        }
        dst[i] = c;
    }
    dst[i] = '\0';
}

// Parse exact fixed-prefix field tokens separated by '|'
bool next_token(const char*& p, const char* end, const char*& tok_start, size_t& tok_len) noexcept {
    if (p > end) {
        return false;
    }
    tok_start = p;
    while (p < end && *p != '|') {
        ++p;
    }
    tok_len = static_cast<size_t>(p - tok_start);
    if (p < end && *p == '|') {
        ++p;
    }
    return true;
}

bool parse_u64_exact(const char* s, size_t len, uint64_t& out) noexcept {
    if (len == 0U) {
        return false;
    }
    uint64_t v = 0ULL;
    for (size_t i = 0U; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        const uint64_t digit = static_cast<uint64_t>(s[i] - '0');
        v = (v * 10ULL) + digit;
    }
    out = v;
    return true;
}

} // namespace

size_t AuditRecord::format_line(char* out, size_t cap) const noexcept {
    if (out == nullptr || cap < 200U) {
        return 0U;
    }
    char prev_hex[65]{};
    char curr_hex[65]{};
    crypto::bytes_to_hex(prev_hmac.data(), prev_hmac.size(), prev_hex, sizeof(prev_hex));
    crypto::bytes_to_hex(hmac.data(), hmac.size(), curr_hex, sizeof(curr_hex));

    char clean_src[32]{};
    char clean_detail[kMaxDetailLen]{};
    sanitize_field(event.source.data(), clean_src, sizeof(clean_src));
    sanitize_field(event.detail.data(), clean_detail, sizeof(clean_detail));

    // Scale numeric fields to fixed milli-units (integer deterministic across platforms/locales)
    const long long conf_milli = static_cast<long long>(event.confidence * 1000.0F);
    const long long metric_milli = static_cast<long long>(event.metric_value * 1000.0F);
    const long long thresh_milli = static_cast<long long>(event.threshold * 1000.0F);

    const int written = std::snprintf(
        out,
        cap,
        "IDX=%llu|EPOCH=%u|TS_US=%llu|TYPE=%s|TIER=%u|SEV=%s|CONF_M=%lld|METRIC_M=%lld|THRESH_M=%lld|SRC=%s|DETAIL=%s|PREV=%s|HMAC=%s\n",
        static_cast<unsigned long long>(index),
        static_cast<unsigned int>(boot_epoch),
        static_cast<unsigned long long>(timestamp_us),
        to_string(event.attack_type),
        static_cast<unsigned int>(event.tier),
        to_string(event.severity),
        conf_milli,
        metric_milli,
        thresh_milli,
        clean_src,
        clean_detail,
        prev_hex,
        curr_hex);
    if (written <= 0 || static_cast<size_t>(written) >= cap) {
        return 0U;
    }
    return static_cast<size_t>(written);
}

AuditLedgerEngine::AuditLedgerEngine(const std::array<uint8_t, kHmacKeyBytes>& key,
                                     uint32_t boot_epoch) noexcept
    : key_(key), boot_epoch_(boot_epoch) {
    prepared_key_.init(key_.data(), key_.size());
    prev_hmac_.fill(0U);
}

void AuditLedgerEngine::seed_tail(uint64_t next_index,
                                  uint32_t boot_epoch,
                                  const std::array<uint8_t, kSha256DigestBytes>& last_hmac) noexcept {
    next_index_ = next_index;
    boot_epoch_ = boot_epoch;
    prev_hmac_ = last_hmac;
}

void AuditLedgerEngine::reset(uint32_t boot_epoch) noexcept {
    next_index_ = 0U;
    boot_epoch_ = boot_epoch;
    prev_hmac_.fill(0U);
    pending_.clear();
}

void AuditLedgerEngine::compute_record_hmac(const AuditRecord& rec,
                                            const crypto::PreparedHmacKey& prepared_key,
                                            std::array<uint8_t, kSha256DigestBytes>& out_hmac) noexcept {
    char prev_hex[65]{};
    crypto::bytes_to_hex(rec.prev_hmac.data(), rec.prev_hmac.size(), prev_hex, sizeof(prev_hex));

    char clean_src[32]{};
    char clean_detail[kMaxDetailLen]{};
    sanitize_field(rec.event.source.data(), clean_src, sizeof(clean_src));
    sanitize_field(rec.event.detail.data(), clean_detail, sizeof(clean_detail));

    const long long conf_milli = static_cast<long long>(rec.event.confidence * 1000.0F);
    const long long metric_milli = static_cast<long long>(rec.event.metric_value * 1000.0F);
    const long long thresh_milli = static_cast<long long>(rec.event.threshold * 1000.0F);

    char canonical[384]{};
    const int n = std::snprintf(
        canonical,
        sizeof(canonical),
        "IDX=%llu|EPOCH=%u|TS_US=%llu|TYPE=%s|TIER=%u|SEV=%s|CONF_M=%lld|METRIC_M=%lld|THRESH_M=%lld|SRC=%s|DETAIL=%s|PREV=%s",
        static_cast<unsigned long long>(rec.index),
        static_cast<unsigned int>(rec.boot_epoch),
        static_cast<unsigned long long>(rec.timestamp_us),
        to_string(rec.event.attack_type),
        static_cast<unsigned int>(rec.event.tier),
        to_string(rec.event.severity),
        conf_milli,
        metric_milli,
        thresh_milli,
        clean_src,
        clean_detail,
        prev_hex);
    const size_t msg_len = (n > 0) ? std::min(static_cast<size_t>(n), sizeof(canonical) - 1U) : 0U;
    prepared_key.compute(reinterpret_cast<const uint8_t*>(canonical), msg_len, out_hmac);
}

AuditRecord AuditLedgerEngine::append(const DetectionEvent& event) noexcept {
    AuditRecord rec{};
    rec.index = next_index_;
    rec.boot_epoch = boot_epoch_;
    rec.timestamp_us = event.timestamp_us;
    rec.event = event;
    rec.prev_hmac = prev_hmac_;
    compute_record_hmac(rec, prepared_key_, rec.hmac);

    prev_hmac_ = rec.hmac;
    ++next_index_;
    if (sink_fn_ != nullptr) {
        // Persist synchronously when attached so high-rate floods never drop chain indices in RAM.
        sink_fn_(rec, sink_ctx_);
    } else {
        pending_.push_overwrite(rec);
    }
    return rec;
}

bool AuditLedgerEngine::verify_line(const char* line,
                                    size_t len,
                                    const std::array<uint8_t, kHmacKeyBytes>& key,
                                    uint64_t expected_index,
                                    const std::array<uint8_t, kSha256DigestBytes>& expected_prev_hmac,
                                    uint64_t& out_index,
                                    uint32_t& out_epoch,
                                    std::array<uint8_t, kSha256DigestBytes>& out_hmac) noexcept {
    if (line == nullptr || len < 140U) {
        return false;
    }
    while (len > 0U && (line[len - 1U] == '\n' || line[len - 1U] == '\r')) {
        --len;
    }

    const char* end = line + len;
    const char* p = line;

    // Expected 13 pipe-delimited fields:
    // 0:IDX= 1:EPOCH= 2:TS_US= 3:TYPE= 4:TIER= 5:SEV= 6:CONF_M= 7:METRIC_M= 8:THRESH_M= 9:SRC= 10:DETAIL= 11:PREV= 12:HMAC=
    const char* tokens[13]{};
    size_t tok_lens[13]{};
    for (size_t i = 0U; i < 13U; ++i) {
        if (!next_token(p, end, tokens[i], tok_lens[i])) {
            return false;
        }
    }
    if (p != end) {
        return false;
    }

    if (tok_lens[0] <= 4U || std::strncmp(tokens[0], "IDX=", 4U) != 0) {
        return false;
    }
    if (tok_lens[1] <= 6U || std::strncmp(tokens[1], "EPOCH=", 6U) != 0) {
        return false;
    }
    if (tok_lens[11] != (5U + 64U) || std::strncmp(tokens[11], "PREV=", 5U) != 0) {
        return false;
    }
    if (tok_lens[12] != (5U + 64U) || std::strncmp(tokens[12], "HMAC=", 5U) != 0) {
        return false;
    }

    uint64_t idx = 0U;
    uint64_t epoch64 = 0U;
    if (!parse_u64_exact(tokens[0] + 4U, tok_lens[0] - 4U, idx) ||
        !parse_u64_exact(tokens[1] + 6U, tok_lens[1] - 6U, epoch64)) {
        return false;
    }
    if (idx != expected_index) {
        return false;
    }

    std::array<uint8_t, kSha256DigestBytes> prev_bytes{};
    std::array<uint8_t, kSha256DigestBytes> stored_hmac{};
    if (!crypto::hex_to_bytes(tokens[11] + 5U, 64U, prev_bytes.data(), prev_bytes.size()) ||
        !crypto::hex_to_bytes(tokens[12] + 5U, 64U, stored_hmac.data(), stored_hmac.size())) {
        return false;
    }
    if (!crypto::constant_time_equal(prev_bytes.data(), expected_prev_hmac.data(), kSha256DigestBytes)) {
        return false;
    }

    // Recompute HMAC over exact substring preceding "|HMAC="
    const char* hmac_sep = tokens[12] - 1U;
    if (hmac_sep <= line || *hmac_sep != '|') {
        return false;
    }
    const size_t signed_len = static_cast<size_t>(hmac_sep - line);
    std::array<uint8_t, kSha256DigestBytes> calc_hmac{};
    crypto::hmac_sha256(key.data(), key.size(), reinterpret_cast<const uint8_t*>(line), signed_len, calc_hmac);

    if (!crypto::constant_time_equal(calc_hmac.data(), stored_hmac.data(), kSha256DigestBytes)) {
        return false;
    }

    out_index = idx;
    out_epoch = static_cast<uint32_t>(epoch64);
    out_hmac = stored_hmac;
    return true;
}

} // namespace ids
