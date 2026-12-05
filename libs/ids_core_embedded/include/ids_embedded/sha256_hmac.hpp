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

// Zero-heap RFC 2104 HMAC-SHA256.
void hmac_sha256(const uint8_t* key,
                 size_t key_len,
                 const uint8_t* data,
                 size_t data_len,
                 std::array<uint8_t, kSha256DigestBytes>& out_mac) noexcept;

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

void bytes_to_hex(const uint8_t* bytes, size_t len, char* out_hex, size_t out_size) noexcept;
[[nodiscard]] bool hex_to_bytes(const char* hex, size_t hex_len, uint8_t* out_bytes, size_t out_cap) noexcept;

} // namespace ids::crypto

#endif // IDS_EMBEDDED_SHA256_HMAC_HPP
