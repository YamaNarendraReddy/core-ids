// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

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

void PreparedHmacKey::init(const uint8_t* key, size_t key_len) noexcept {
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
    std::array<uint8_t, 64> opad{};
    for (size_t i = 0U; i < 64U; ++i) {
        ipad[i] = static_cast<uint8_t>(key_block[i] ^ 0x36U);
        opad[i] = static_cast<uint8_t>(key_block[i] ^ 0x5CU);
    }
    inner_prefix_.reset();
    inner_prefix_.update(ipad.data(), ipad.size());
    outer_prefix_.reset();
    outer_prefix_.update(opad.data(), opad.size());
    initialized_ = true;
}

void PreparedHmacKey::compute(const uint8_t* data,
                              size_t data_len,
                              std::array<uint8_t, kSha256DigestBytes>& out_mac) const noexcept {
    Sha256 inner = inner_prefix_;
    inner.update(data, data_len);
    std::array<uint8_t, kSha256DigestBytes> inner_digest{};
    inner.finalize(inner_digest);

    Sha256 outer = outer_prefix_;
    outer.update(inner_digest.data(), inner_digest.size());
    outer.finalize(out_mac);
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

void derive_domain_subkey(const std::array<uint8_t, kHmacKeyBytes>& master_key,
                          const char* context_label,
                          std::array<uint8_t, kHmacKeyBytes>& out_subkey) noexcept {
    // RFC 5869 HKDF-Extract with fixed domain salt + HKDF-Expand(PRK, context_label || 0x01)
    static constexpr uint8_t kSalt[] = {'I', 'D', 'S', '-', 'H', 'K', 'D', 'F', '-', 'V', '1'};
    std::array<uint8_t, kSha256DigestBytes> prk{};
    hmac_sha256(kSalt, sizeof(kSalt), master_key.data(), master_key.size(), prk);

    HmacSha256Stream expand;
    expand.init(prk.data(), prk.size());
    if (context_label != nullptr) {
        expand.update(reinterpret_cast<const uint8_t*>(context_label), std::strlen(context_label));
    }
    const uint8_t counter = 0x01U;
    expand.update(&counter, 1U);
    expand.finalize(out_subkey);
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

namespace {

constexpr std::array<uint32_t, 256> make_crc32_ieee_table() noexcept {
    std::array<uint32_t, 256> tbl{};
    for (uint32_t i = 0U; i < 256U; ++i) {
        uint32_t c = i;
        for (uint8_t bit = 0U; bit < 8U; ++bit) {
            const uint32_t mask = static_cast<uint32_t>(-static_cast<int32_t>(c & 1U));
            c = (c >> 1U) ^ (0xEDB88320U & mask);
        }
        tbl[i] = c;
    }
    return tbl;
}

// Stored in Flash .rodata on MCUs (0 B internal DRAM); 8x faster than bit-by-bit loop.
inline constexpr std::array<uint32_t, 256> kCrc32IeeeTable = make_crc32_ieee_table();

} // namespace

uint32_t crc32_ieee(const uint8_t* data, size_t len) noexcept {
    if (data == nullptr) {
        return 0U;
    }
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; ++i) {
        const uint8_t idx = static_cast<uint8_t>((crc ^ static_cast<uint32_t>(data[i])) & 0xFFU);
        crc = (crc >> 8U) ^ kCrc32IeeeTable[idx];
    }
    return ~crc;
}

uint8_t crc8_j1850(const uint8_t* data, size_t len) noexcept {
    if (data == nullptr) {
        return 0U;
    }
    uint8_t crc = 0xFFU;
    for (size_t i = 0U; i < len; ++i) {
        crc ^= data[i];
        for (uint8_t bit = 0U; bit < 8U; ++bit) {
            if ((crc & 0x80U) != 0U) {
                crc = static_cast<uint8_t>((crc << 1U) ^ 0x1DU);
            } else {
                crc = static_cast<uint8_t>(crc << 1U);
            }
        }
    }
    return static_cast<uint8_t>(crc ^ 0xFFU);
}

namespace {

[[nodiscard]] inline uint32_t rotl32(uint32_t x, uint32_t n) noexcept {
    return (x << n) | (x >> (32U - n));
}

[[nodiscard]] inline uint32_t load_le32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8U) |
           (static_cast<uint32_t>(p[2]) << 16U) |
           (static_cast<uint32_t>(p[3]) << 24U);
}

inline void store_le32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    p[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

inline void chacha_qr(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) noexcept {
    a += b; d = rotl32(d ^ a, 16U);
    c += d; b = rotl32(b ^ c, 12U);
    a += b; d = rotl32(d ^ a, 8U);
    c += d; b = rotl32(b ^ c, 7U);
}

void chacha20_block(const uint8_t key[kAeadKeyBytes],
                    uint32_t counter,
                    const uint8_t nonce[kAeadNonceBytes],
                    uint8_t out_block[64]) noexcept {
    uint32_t state[16]{
        0x61707865U, 0x3320646eU, 0x79622d32U, 0x6b206574U,
        load_le32(key + 0U),  load_le32(key + 4U),  load_le32(key + 8U),  load_le32(key + 12U),
        load_le32(key + 16U), load_le32(key + 20U), load_le32(key + 24U), load_le32(key + 28U),
        counter,
        load_le32(nonce + 0U), load_le32(nonce + 4U), load_le32(nonce + 8U)
    };
    uint32_t x[16]{};
    std::memcpy(x, state, sizeof(x));

    for (int i = 0; i < 10; ++i) {
        chacha_qr(x[0], x[4], x[8], x[12]);
        chacha_qr(x[1], x[5], x[9], x[13]);
        chacha_qr(x[2], x[6], x[10], x[14]);
        chacha_qr(x[3], x[7], x[11], x[15]);
        chacha_qr(x[0], x[5], x[10], x[15]);
        chacha_qr(x[1], x[6], x[11], x[12]);
        chacha_qr(x[2], x[7], x[8], x[13]);
        chacha_qr(x[3], x[4], x[9], x[14]);
    }
    for (size_t i = 0U; i < 16U; ++i) {
        store_le32(out_block + (i * 4U), x[i] + state[i]);
    }
}

class Poly1305Ctx {
public:
    void init(const uint8_t key32[32]) noexcept {
        r_[0] = load_le32(key32 + 0U) & 0x3ffffffU;
        r_[1] = (load_le32(key32 + 3U) >> 2U) & 0x3ffff03U;
        r_[2] = (load_le32(key32 + 6U) >> 4U) & 0x3ffc0ffU;
        r_[3] = (load_le32(key32 + 9U) >> 6U) & 0x3f03fffU;
        r_[4] = (load_le32(key32 + 12U) >> 8U) & 0x00fffffU;

        s_[0] = r_[1] * 5U;
        s_[1] = r_[2] * 5U;
        s_[2] = r_[3] * 5U;
        s_[3] = r_[4] * 5U;

        h_[0] = h_[1] = h_[2] = h_[3] = h_[4] = 0U;
        pad_[0] = load_le32(key32 + 16U);
        pad_[1] = load_le32(key32 + 20U);
        pad_[2] = load_le32(key32 + 24U);
        pad_[3] = load_le32(key32 + 28U);
    }

    void block(const uint8_t m[16], bool final_short_or_empty = false) noexcept {
        const uint32_t hibit = final_short_or_empty ? 0U : (1U << 24U);
        const uint32_t t0 = load_le32(m + 0U);
        const uint32_t t1 = load_le32(m + 4U);
        const uint32_t t2 = load_le32(m + 8U);
        const uint32_t t3 = load_le32(m + 12U);

        h_[0] += t0 & 0x3ffffffU;
        h_[1] += ((t0 >> 26U) | (t1 << 6U)) & 0x3ffffffU;
        h_[2] += ((t1 >> 20U) | (t2 << 12U)) & 0x3ffffffU;
        h_[3] += ((t2 >> 14U) | (t3 << 18U)) & 0x3ffffffU;
        h_[4] += (t3 >> 8U) | hibit;

        const uint64_t d0 = static_cast<uint64_t>(h_[0]) * r_[0] +
                            static_cast<uint64_t>(h_[1]) * s_[3] +
                            static_cast<uint64_t>(h_[2]) * s_[2] +
                            static_cast<uint64_t>(h_[3]) * s_[1] +
                            static_cast<uint64_t>(h_[4]) * s_[0];
        const uint64_t d1 = static_cast<uint64_t>(h_[0]) * r_[1] +
                            static_cast<uint64_t>(h_[1]) * r_[0] +
                            static_cast<uint64_t>(h_[2]) * s_[3] +
                            static_cast<uint64_t>(h_[3]) * s_[2] +
                            static_cast<uint64_t>(h_[4]) * s_[1];
        const uint64_t d2 = static_cast<uint64_t>(h_[0]) * r_[2] +
                            static_cast<uint64_t>(h_[1]) * r_[1] +
                            static_cast<uint64_t>(h_[2]) * r_[0] +
                            static_cast<uint64_t>(h_[3]) * s_[3] +
                            static_cast<uint64_t>(h_[4]) * s_[2];
        const uint64_t d3 = static_cast<uint64_t>(h_[0]) * r_[3] +
                            static_cast<uint64_t>(h_[1]) * r_[2] +
                            static_cast<uint64_t>(h_[2]) * r_[1] +
                            static_cast<uint64_t>(h_[3]) * r_[0] +
                            static_cast<uint64_t>(h_[4]) * s_[3];
        const uint64_t d4 = static_cast<uint64_t>(h_[0]) * r_[4] +
                            static_cast<uint64_t>(h_[1]) * r_[3] +
                            static_cast<uint64_t>(h_[2]) * r_[2] +
                            static_cast<uint64_t>(h_[3]) * r_[1] +
                            static_cast<uint64_t>(h_[4]) * r_[0];

        uint32_t c = 0U;
        c = static_cast<uint32_t>(d0 >> 26U); h_[0] = static_cast<uint32_t>(d0) & 0x3ffffffU;
        const uint64_t a1 = d1 + c; c = static_cast<uint32_t>(a1 >> 26U); h_[1] = static_cast<uint32_t>(a1) & 0x3ffffffU;
        const uint64_t a2 = d2 + c; c = static_cast<uint32_t>(a2 >> 26U); h_[2] = static_cast<uint32_t>(a2) & 0x3ffffffU;
        const uint64_t a3 = d3 + c; c = static_cast<uint32_t>(a3 >> 26U); h_[3] = static_cast<uint32_t>(a3) & 0x3ffffffU;
        const uint64_t a4 = d4 + c; c = static_cast<uint32_t>(a4 >> 26U); h_[4] = static_cast<uint32_t>(a4) & 0x3ffffffU;
        h_[0] += c * 5U;
        c = h_[0] >> 26U;
        h_[0] &= 0x3ffffffU;
        h_[1] += c;
    }

    void update_padded16(const uint8_t* data, size_t len) noexcept {
        if (data == nullptr || len == 0U) {
            return;
        }
        size_t off = 0U;
        while (len - off >= 16U) {
            block(data + off, false);
            off += 16U;
        }
        if (off < len) {
            uint8_t tail[16]{};
            std::memcpy(tail, data + off, len - off);
            block(tail, false);
        }
    }

    void finish(uint8_t out_tag[kAeadTagBytes]) noexcept {
        uint32_t c = h_[1] >> 26U; h_[1] &= 0x3ffffffU;
        h_[2] += c; c = h_[2] >> 26U; h_[2] &= 0x3ffffffU;
        h_[3] += c; c = h_[3] >> 26U; h_[3] &= 0x3ffffffU;
        h_[4] += c; c = h_[4] >> 26U; h_[4] &= 0x3ffffffU;
        h_[0] += c * 5U; c = h_[0] >> 26U; h_[0] &= 0x3ffffffU;
        h_[1] += c;

        uint32_t g[5]{};
        g[0] = h_[0] + 5U; c = g[0] >> 26U; g[0] &= 0x3ffffffU;
        g[1] = h_[1] + c; c = g[1] >> 26U; g[1] &= 0x3ffffffU;
        g[2] = h_[2] + c; c = g[2] >> 26U; g[2] &= 0x3ffffffU;
        g[3] = h_[3] + c; c = g[3] >> 26U; g[3] &= 0x3ffffffU;
        g[4] = h_[4] + c - (1U << 26U);

        const uint32_t mask = (g[4] >> 31U) - 1U;
        for (size_t i = 0U; i < 5U; ++i) {
            h_[i] = (h_[i] & ~mask) | (g[i] & mask);
        }

        const uint64_t f0 = static_cast<uint64_t>(h_[0] | (h_[1] << 26U)) + pad_[0];
        const uint64_t f1 = static_cast<uint64_t>((h_[1] >> 6U) | (h_[2] << 20U)) + pad_[1] + (f0 >> 32U);
        const uint64_t f2 = static_cast<uint64_t>((h_[2] >> 12U) | (h_[3] << 14U)) + pad_[2] + (f1 >> 32U);
        const uint64_t f3 = static_cast<uint64_t>((h_[3] >> 18U) | (h_[4] << 8U)) + pad_[3] + (f2 >> 32U);

        store_le32(out_tag + 0U, static_cast<uint32_t>(f0));
        store_le32(out_tag + 4U, static_cast<uint32_t>(f1));
        store_le32(out_tag + 8U, static_cast<uint32_t>(f2));
        store_le32(out_tag + 12U, static_cast<uint32_t>(f3));
    }

private:
    uint32_t r_[5]{};
    uint32_t s_[4]{};
    uint32_t h_[5]{};
    uint32_t pad_[4]{};
};

void compute_aead_tag(const uint8_t key[kAeadKeyBytes],
                      const uint8_t nonce[kAeadNonceBytes],
                      const uint8_t* aad,
                      size_t aad_len,
                      const uint8_t* ciphertext,
                      size_t ct_len,
                      uint8_t out_tag[kAeadTagBytes]) noexcept {
    uint8_t otk[64]{};
    chacha20_block(key, 0U, nonce, otk);

    Poly1305Ctx poly;
    poly.init(otk);
    poly.update_padded16(aad, aad_len);
    poly.update_padded16(ciphertext, ct_len);

    uint8_t lens[16]{};
    const uint64_t a64 = static_cast<uint64_t>(aad_len);
    const uint64_t c64 = static_cast<uint64_t>(ct_len);
    for (size_t i = 0U; i < 8U; ++i) {
        lens[i] = static_cast<uint8_t>((a64 >> (i * 8U)) & 0xFFULL);
        lens[8U + i] = static_cast<uint8_t>((c64 >> (i * 8U)) & 0xFFULL);
    }
    poly.block(lens, false);
    poly.finish(out_tag);
    otk[0] = 0U;
}

} // namespace

void chacha20_xor(const uint8_t key[kAeadKeyBytes],
                  uint32_t initial_counter,
                  const uint8_t nonce[kAeadNonceBytes],
                  const uint8_t* in,
                  uint8_t* out,
                  size_t len) noexcept {
    if (key == nullptr || nonce == nullptr || out == nullptr || (len > 0U && in == nullptr)) {
        return;
    }
    uint8_t block[64]{};
    size_t off = 0U;
    uint32_t counter = initial_counter;
    while (off < len) {
        chacha20_block(key, counter++, nonce, block);
        const size_t chunk = std::min<size_t>(64U, len - off);
        for (size_t i = 0U; i < chunk; ++i) {
            out[off + i] = static_cast<uint8_t>(in[off + i] ^ block[i]);
        }
        off += chunk;
    }
}

void aead_chacha20_poly1305_encrypt(const uint8_t key[kAeadKeyBytes],
                                    const uint8_t nonce[kAeadNonceBytes],
                                    const uint8_t* aad,
                                    size_t aad_len,
                                    const uint8_t* plaintext,
                                    size_t pt_len,
                                    uint8_t* ciphertext,
                                    uint8_t out_tag[kAeadTagBytes]) noexcept {
    chacha20_xor(key, 1U, nonce, plaintext, ciphertext, pt_len);
    compute_aead_tag(key, nonce, aad, aad_len, ciphertext, pt_len, out_tag);
}

bool aead_chacha20_poly1305_decrypt(const uint8_t key[kAeadKeyBytes],
                                    const uint8_t nonce[kAeadNonceBytes],
                                    const uint8_t* aad,
                                    size_t aad_len,
                                    const uint8_t* ciphertext,
                                    size_t ct_len,
                                    const uint8_t tag[kAeadTagBytes],
                                    uint8_t* out_plaintext) noexcept {
    if (key == nullptr || nonce == nullptr || tag == nullptr) {
        return false;
    }
    uint8_t expected_tag[kAeadTagBytes]{};
    compute_aead_tag(key, nonce, aad, aad_len, ciphertext, ct_len, expected_tag);
    if (!constant_time_equal(expected_tag, tag, kAeadTagBytes)) {
        return false;
    }
    chacha20_xor(key, 1U, nonce, ciphertext, out_plaintext, ct_len);
    return true;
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
