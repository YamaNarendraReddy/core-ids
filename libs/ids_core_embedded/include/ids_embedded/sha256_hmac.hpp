// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef IDS_EMBEDDED_SHA256_HMAC_HPP
#define IDS_EMBEDDED_SHA256_HMAC_HPP

#include "ids_embedded/types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace ids::crypto {

// Zero-heap streaming SHA-256 context (FIPS 180-4 compliant).
class Sha256 {
public:
    Sha256() noexcept { reset(); }

    void reset() noexcept;
    void update(const uint8_t* data, size_t len) noexcept;
    void finalize(std::array<uint8_t, kSha256DigestBytes>& digest) noexcept;

    static void hash(const uint8_t* data,
                     size_t len,
                     std::array<uint8_t, kSha256DigestBytes>& digest) noexcept;

private:
    void transform_block(const uint8_t block[64]) noexcept;

    std::array<uint32_t, 8> state_{};
    std::array<uint8_t, 64> buffer_{};
    uint64_t total_bytes_{0U};
    size_t buffer_len_{0U};
};

// Precomputed HMAC-SHA256 key contexts avoiding redundant 64-byte ipad/opad compressions.
class PreparedHmacKey {
public:
    void init(const uint8_t* key, size_t key_len) noexcept;
    void compute(const uint8_t* data,
                 size_t data_len,
                 std::array<uint8_t, kSha256DigestBytes>& out_mac) const noexcept;
    [[nodiscard]] bool initialized() const noexcept { return initialized_; }

private:
    Sha256 inner_prefix_{};
    Sha256 outer_prefix_{};
    bool initialized_{false};
};

// Zero-heap RFC 2104 HMAC-SHA256.
void hmac_sha256(const uint8_t* key,
                 size_t key_len,
                 const uint8_t* data,
                 size_t data_len,
                 std::array<uint8_t, kSha256DigestBytes>& out_mac) noexcept;

// Domain-separated RFC 5869 HKDF-SHA256 subkey derivation (wire key vs audit key).
void derive_domain_subkey(const std::array<uint8_t, kHmacKeyBytes>& master_key,
                          const char* context_label,
                          std::array<uint8_t, kHmacKeyBytes>& out_subkey) noexcept;

// Streaming HMAC helper for multi-part messages without intermediate concatenation.
class HmacSha256Stream {
public:
    void init(const uint8_t* key, size_t key_len) noexcept;
    void update(const uint8_t* data, size_t len) noexcept;
    void finalize(std::array<uint8_t, kSha256DigestBytes>& out_mac) noexcept;

private:
    Sha256 inner_{};
    std::array<uint8_t, 64> opad_{};
};

[[nodiscard]] bool constant_time_equal(const uint8_t* a, const uint8_t* b, size_t len) noexcept;
[[nodiscard]] uint32_t crc32_ieee(const uint8_t* data, size_t len) noexcept;
[[nodiscard]] uint8_t crc8_j1850(const uint8_t* data, size_t len) noexcept;

// Zero-heap RFC 8439 ChaCha20-Poly1305 AEAD (constant-time, 0B persistent RAM).
inline constexpr size_t kAeadKeyBytes = 32U;
inline constexpr size_t kAeadNonceBytes = 12U;
inline constexpr size_t kAeadTagBytes = 16U;

void chacha20_xor(const uint8_t key[kAeadKeyBytes],
                  uint32_t initial_counter,
                  const uint8_t nonce[kAeadNonceBytes],
                  const uint8_t* in,
                  uint8_t* out,
                  size_t len) noexcept;

void aead_chacha20_poly1305_encrypt(const uint8_t key[kAeadKeyBytes],
                                    const uint8_t nonce[kAeadNonceBytes],
                                    const uint8_t* aad,
                                    size_t aad_len,
                                    const uint8_t* plaintext,
                                    size_t pt_len,
                                    uint8_t* ciphertext,
                                    uint8_t out_tag[kAeadTagBytes]) noexcept;

[[nodiscard]] bool aead_chacha20_poly1305_decrypt(const uint8_t key[kAeadKeyBytes],
                                                  const uint8_t nonce[kAeadNonceBytes],
                                                  const uint8_t* aad,
                                                  size_t aad_len,
                                                  const uint8_t* ciphertext,
                                                  size_t ct_len,
                                                  const uint8_t tag[kAeadTagBytes],
                                                  uint8_t* out_plaintext) noexcept;

void bytes_to_hex(const uint8_t* bytes, size_t len, char* out_hex, size_t out_size) noexcept;
[[nodiscard]] bool hex_to_bytes(const char* hex, size_t hex_len, uint8_t* out_bytes, size_t out_cap) noexcept;

} // namespace ids::crypto

#endif // IDS_EMBEDDED_SHA256_HMAC_HPP
