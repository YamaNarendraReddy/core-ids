#include "ids_embedded/sha256_hmac.hpp"

#include <algorithm>
#include <cstring>

namespace ids::crypto {

namespace {

constexpr std::array<uint32_t, 64> kSha256Constants = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

[[nodiscard]] constexpr uint32_t rotr32(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32U - n));
}

[[nodiscard]] constexpr uint8_t nibble_to_hex(uint8_t v) noexcept {
    return static_cast<uint8_t>(v < 10U ? ('0' + v) : ('a' + (v - 10U)));
}

[[nodiscard]] int hex_char_val(char c) noexcept {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

} // namespace

void Sha256::reset() noexcept {
    state_ = {0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
              0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    buffer_.fill(0U);
    total_bytes_ = 0U;
    buffer_len_ = 0U;
}

void Sha256::transform_block(const uint8_t block[64]) noexcept {
    uint32_t w[64]{};
    for (size_t i = 0U; i < 16U; ++i) {
        const size_t idx = i * 4U;
        w[i] = (static_cast<uint32_t>(block[idx]) << 24U) |
               (static_cast<uint32_t>(block[idx + 1U]) << 16U) |
               (static_cast<uint32_t>(block[idx + 2U]) << 8U) |
               static_cast<uint32_t>(block[idx + 3U]);
    }
    for (size_t i = 16U; i < 64U; ++i) {
        const uint32_t s0 = rotr32(w[i - 15U], 7U) ^ rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
        const uint32_t s1 = rotr32(w[i - 2U], 17U) ^ rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    uint32_t a = state_[0];
    uint32_t b = state_[1];
    uint32_t c = state_[2];
    uint32_t d = state_[3];
    uint32_t e = state_[4];
    uint32_t f = state_[5];
    uint32_t g = state_[6];
    uint32_t h = state_[7];

    for (size_t i = 0U; i < 64U; ++i) {
        const uint32_t s1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
        const uint32_t ch = (e & f) ^ ((~e) & g);
        const uint32_t temp1 = h + s1 + ch + kSha256Constants[i] + w[i];
        const uint32_t s0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t temp2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
}

void Sha256::update(const uint8_t* data, size_t len) noexcept {
    if (data == nullptr || len == 0U) {
        return;
    }
    total_bytes_ += static_cast<uint64_t>(len);
    size_t offset = 0U;

    if (buffer_len_ > 0U) {
        const size_t space = 64U - buffer_len_;
        const size_t copy_len = std::min(space, len);
        std::memcpy(buffer_.data() + buffer_len_, data, copy_len);
        buffer_len_ += copy_len;
        offset += copy_len;
        if (buffer_len_ == 64U) {
            transform_block(buffer_.data());
            buffer_len_ = 0U;
        }
    }

    while ((len - offset) >= 64U) {
        transform_block(data + offset);
        offset += 64U;
    }

    const size_t rem = len - offset;
    if (rem > 0U) {
        std::memcpy(buffer_.data(), data + offset, rem);
        buffer_len_ = rem;
    }
}

void Sha256::finalize(std::array<uint8_t, kSha256DigestBytes>& digest) noexcept {
    const uint64_t total_bits = total_bytes_ * 8ULL;

    buffer_[buffer_len_++] = 0x80U;
    if (buffer_len_ > 56U) {
        while (buffer_len_ < 64U) {
            buffer_[buffer_len_++] = 0x00U;
        }
        transform_block(buffer_.data());
        buffer_len_ = 0U;
    }
    while (buffer_len_ < 56U) {
        buffer_[buffer_len_++] = 0x00U;
    }
    for (size_t i = 0U; i < 8U; ++i) {
        buffer_[56U + i] = static_cast<uint8_t>((total_bits >> ((7U - i) * 8U)) & 0xFFU);
    }
    transform_block(buffer_.data());

    for (size_t i = 0U; i < 8U; ++i) {
        digest[i * 4U] = static_cast<uint8_t>((state_[i] >> 24U) & 0xFFU);
        digest[i * 4U + 1U] = static_cast<uint8_t>((state_[i] >> 16U) & 0xFFU);
        digest[i * 4U + 2U] = static_cast<uint8_t>((state_[i] >> 8U) & 0xFFU);
        digest[i * 4U + 3U] = static_cast<uint8_t>(state_[i] & 0xFFU);
    }
    reset();
}

void Sha256::hash(const uint8_t* data,
                  size_t len,
                  std::array<uint8_t, kSha256DigestBytes>& digest) noexcept {
    Sha256 ctx;
    ctx.update(data, len);
    ctx.finalize(digest);
}

void HmacSha256Stream::init(const uint8_t* key, size_t key_len) noexcept {
    std::array<uint8_t, 64> key_block{};
    if (key != nullptr && key_len > 0U) {
        if (key_len > 64U) {
            std::array<uint8_t, kSha256DigestBytes> hashed_key{};
            Sha256::hash(key, key_len, hashed_key);
            std::memcpy(key_block.data(), hashed_key.data(), hashed_key.size());
        } else {
            std::memcpy(key_block.data(), key, key_len);
        }
    }

    std::array<uint8_t, 64> ipad{};
    for (size_t i = 0U; i < 64U; ++i) {
        ipad[i] = static_cast<uint8_t>(key_block[i] ^ 0x36U);
        opad_[i] = static_cast<uint8_t>(key_block[i] ^ 0x5CU);
    }
    inner_.reset();
    inner_.update(ipad.data(), ipad.size());
}

void HmacSha256Stream::update(const uint8_t* data, size_t len) noexcept {
    inner_.update(data, len);
}

void HmacSha256Stream::finalize(std::array<uint8_t, kSha256DigestBytes>& out_mac) noexcept {
    std::array<uint8_t, kSha256DigestBytes> inner_digest{};
    inner_.finalize(inner_digest);

    Sha256 outer;
    outer.update(opad_.data(), opad_.size());
    outer.update(inner_digest.data(), inner_digest.size());
    outer.finalize(out_mac);
}

void hmac_sha256(const uint8_t* key,
                 size_t key_len,
                 const uint8_t* data,
                 size_t data_len,
                 std::array<uint8_t, kSha256DigestBytes>& out_mac) noexcept {
    HmacSha256Stream stream;
    stream.init(key, key_len);
    stream.update(data, data_len);
    stream.finalize(out_mac);
}

bool constant_time_equal(const uint8_t* a, const uint8_t* b, size_t len) noexcept {
    if (a == nullptr || b == nullptr) {
        return false;
    }
    uint8_t diff = 0U;
    for (size_t i = 0U; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0U;
}

uint32_t crc32_ieee(const uint8_t* data, size_t len) noexcept {
    if (data == nullptr) {
        return 0U;
    }
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; ++i) {
        crc ^= static_cast<uint32_t>(data[i]);
        for (uint8_t bit = 0U; bit < 8U; ++bit) {
            const uint32_t mask = static_cast<uint32_t>(-static_cast<int32_t>(crc & 1U));
            crc = (crc >> 1U) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

void bytes_to_hex(const uint8_t* bytes, size_t len, char* out_hex, size_t out_size) noexcept {
    if (out_hex == nullptr || out_size == 0U) {
        return;
    }
    if (bytes == nullptr) {
        out_hex[0] = '\0';
        return;
    }
    const size_t max_bytes = std::min(len, (out_size - 1U) / 2U);
    for (size_t i = 0U; i < max_bytes; ++i) {
        out_hex[i * 2U] = static_cast<char>(nibble_to_hex(static_cast<uint8_t>((bytes[i] >> 4U) & 0x0FU)));
        out_hex[i * 2U + 1U] = static_cast<char>(nibble_to_hex(static_cast<uint8_t>(bytes[i] & 0x0FU)));
    }
    out_hex[max_bytes * 2U] = '\0';
}

bool hex_to_bytes(const char* hex, size_t hex_len, uint8_t* out_bytes, size_t out_cap) noexcept {
    if (hex == nullptr || out_bytes == nullptr || (hex_len % 2U) != 0U) {
        return false;
    }
    const size_t byte_len = hex_len / 2U;
    if (byte_len > out_cap) {
        return false;
    }
    for (size_t i = 0U; i < byte_len; ++i) {
        const int hi = hex_char_val(hex[i * 2U]);
        const int lo = hex_char_val(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out_bytes[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

} // namespace ids::crypto
