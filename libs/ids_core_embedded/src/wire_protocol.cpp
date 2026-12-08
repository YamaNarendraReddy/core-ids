// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_embedded/wire_protocol.hpp"
#include "ids_embedded/sha256_hmac.hpp"

#include <algorithm>
#include <cstring>

namespace ids::wire {

namespace {

inline void write_u16_le(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
}

inline void write_u32_le(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    p[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

inline void write_u64_le(uint8_t* p, uint64_t v) noexcept {
    for (size_t i = 0U; i < 8U; ++i) {
        p[i] = static_cast<uint8_t>((v >> (i * 8U)) & 0xFFULL);
    }
}

inline void write_f32_le(uint8_t* p, float f) noexcept {
    uint32_t bits = 0U;
    std::memcpy(&bits, &f, sizeof(bits));
    write_u32_le(p, bits);
}

[[nodiscard]] inline uint16_t read_u16_le(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8U);
}

[[nodiscard]] inline uint32_t read_u32_le(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8U) |
           (static_cast<uint32_t>(p[2]) << 16U) | (static_cast<uint32_t>(p[3]) << 24U);
}

[[nodiscard]] inline uint64_t read_u64_le(const uint8_t* p) noexcept {
    uint64_t v = 0ULL;
    for (size_t i = 0U; i < 8U; ++i) {
        v |= (static_cast<uint64_t>(p[i]) << (i * 8U));
    }
    return v;
}

[[nodiscard]] inline float read_f32_le(const uint8_t* p) noexcept {
    const uint32_t bits = read_u32_le(p);
    float f = 0.0F;
    std::memcpy(&f, &bits, sizeof(f));
    return f;
}

} // namespace

void ReplayGuard::reset() noexcept {
    for (auto& e : entries_) {
        e = Entry{};
    }
    access_counter_ = 0U;
}

bool ReplayGuard::check_and_accept(uint16_t node_id, uint32_t seq_num) noexcept {
    if (seq_num == 0U) {
        return false;
    }
    size_t free_idx = kMaxTrackedNodes;
    size_t lru_idx = 0U;
    uint32_t min_tick = 0xFFFFFFFFU;
    for (size_t i = 0U; i < kMaxTrackedNodes; ++i) {
        if (entries_[i].used) {
            if (entries_[i].node_id == node_id) {
                entries_[i].lru_tick = ++access_counter_;
                if (seq_num > entries_[i].last_seq) {
                    const uint32_t delta = seq_num - entries_[i].last_seq;
                    entries_[i].window_mask =
                        (delta >= 32U) ? 1U : ((entries_[i].window_mask << delta) | 1U);
                    entries_[i].last_seq = seq_num;
                    return true;
                }
                const uint32_t back = entries_[i].last_seq - seq_num;
                if (back >= 32U || ((entries_[i].window_mask >> back) & 1U) != 0U) {
                    return false;
                }
                entries_[i].window_mask |= (1U << back);
                return true;
            }
            if (entries_[i].lru_tick < min_tick) {
                min_tick = entries_[i].lru_tick;
                lru_idx = i;
            }
        } else if (free_idx == kMaxTrackedNodes) {
            free_idx = i;
        }
    }
    const size_t target_idx = (free_idx < kMaxTrackedNodes) ? free_idx : lru_idx;
    entries_[target_idx] = Entry{node_id, 0U, seq_num, 1U, ++access_counter_, true};
    return true;
}

bool ReplayGuard::try_advance_epoch(uint16_t node_id, uint32_t boot_epoch, uint32_t seq_num) noexcept {
    if (seq_num == 0U || boot_epoch == 0U) {
        return false;
    }
    for (size_t i = 0U; i < kMaxTrackedNodes; ++i) {
        if (entries_[i].used && entries_[i].node_id == node_id) {
            if (boot_epoch > entries_[i].boot_epoch) {
                entries_[i].boot_epoch = boot_epoch;
                entries_[i].last_seq = seq_num;
                entries_[i].window_mask = 1U;
                entries_[i].lru_tick = ++access_counter_;
                return true;
            }
            return false;
        }
    }
    resync_node(node_id, boot_epoch, seq_num);
    return true;
}

void ReplayGuard::resync_node(uint16_t node_id, uint32_t boot_epoch, uint32_t last_seq) noexcept {
    size_t free_idx = kMaxTrackedNodes;
    size_t lru_idx = 0U;
    uint32_t min_tick = 0xFFFFFFFFU;
    for (size_t i = 0U; i < kMaxTrackedNodes; ++i) {
        if (entries_[i].used) {
            if (entries_[i].node_id == node_id) {
                entries_[i].boot_epoch = boot_epoch;
                entries_[i].last_seq = last_seq;
                entries_[i].window_mask = (last_seq > 0U) ? 1U : 0U;
                entries_[i].lru_tick = ++access_counter_;
                return;
            }
            if (entries_[i].lru_tick < min_tick) {
                min_tick = entries_[i].lru_tick;
                lru_idx = i;
            }
        } else if (free_idx == kMaxTrackedNodes) {
            free_idx = i;
        }
    }
    const size_t target_idx = (free_idx < kMaxTrackedNodes) ? free_idx : lru_idx;
    entries_[target_idx] =
        Entry{node_id, boot_epoch, last_seq, (last_seq > 0U) ? 1U : 0U, ++access_counter_, true};
}

namespace {

void build_aead_nonce(uint16_t node_id,
                      uint32_t seq_num,
                      uint64_t timestamp_us,
                      uint8_t out_nonce[crypto::kAeadNonceBytes]) noexcept {
    // 12-byte deterministic nonce bound directly to header metadata (zero extra wire overhead)
    out_nonce[0] = static_cast<uint8_t>(node_id & 0xFFU);
    out_nonce[1] = static_cast<uint8_t>((node_id >> 8U) & 0xFFU);
    out_nonce[2] = static_cast<uint8_t>(seq_num & 0xFFU);
    out_nonce[3] = static_cast<uint8_t>((seq_num >> 8U) & 0xFFU);
    out_nonce[4] = static_cast<uint8_t>((seq_num >> 16U) & 0xFFU);
    out_nonce[5] = static_cast<uint8_t>((seq_num >> 24U) & 0xFFU);
    for (size_t i = 0U; i < 6U; ++i) {
        out_nonce[6U + i] = static_cast<uint8_t>((timestamp_us >> (i * 8U)) & 0xFFULL);
    }
}

size_t encode_frame_impl(const WireFrame& frame,
                         const std::array<uint8_t, kHmacKeyBytes>* raw_key,
                         const ids::crypto::PreparedHmacKey* prepared_key,
                         const std::array<uint8_t, kHmacKeyBytes>* aead_key,
                         uint8_t* out_buf,
                         size_t out_cap) noexcept {
    if (out_buf == nullptr || frame.payload_len > kMaxWirePayloadBytes) {
        return 0U;
    }
    const size_t total_len = kWireHeaderBytes + frame.payload_len + kWireTrailerBytes;
    if (out_cap < total_len) {
        return 0U;
    }

    const uint8_t version = (aead_key != nullptr) ? kWireAeadVersion : kWireVersion;
    write_u16_le(out_buf, kWireMagic);
    out_buf[2] = version;
    out_buf[3] = static_cast<uint8_t>(frame.msg_type);
    write_u16_le(out_buf + 4, frame.node_id);
    write_u32_le(out_buf + 6, frame.seq_num);
    write_u64_le(out_buf + 10, frame.timestamp_us);
    write_u16_le(out_buf + 18, frame.payload_len);

    const size_t signed_len = kWireHeaderBytes + frame.payload_len;
    if (aead_key != nullptr) {
        uint8_t nonce[crypto::kAeadNonceBytes]{};
        build_aead_nonce(frame.node_id, frame.seq_num, frame.timestamp_us, nonce);
        uint8_t tag[crypto::kAeadTagBytes]{};
        crypto::aead_chacha20_poly1305_encrypt(aead_key->data(),
                                               nonce,
                                               out_buf,
                                               kWireHeaderBytes,
                                               frame.payload.data(),
                                               frame.payload_len,
                                               out_buf + kWireHeaderBytes,
                                               tag);
        std::memcpy(out_buf + signed_len, tag, kWireTruncHmacBytes);
    } else {
        if (frame.payload_len > 0U) {
            std::memcpy(out_buf + kWireHeaderBytes, frame.payload.data(), frame.payload_len);
        }

        std::array<uint8_t, kSha256DigestBytes> mac{};
        if (prepared_key != nullptr && prepared_key->initialized()) {
            prepared_key->compute(out_buf, signed_len, mac);
        } else if (raw_key != nullptr) {
            crypto::hmac_sha256(raw_key->data(), raw_key->size(), out_buf, signed_len, mac);
        } else {
            return 0U;
        }
        std::memcpy(out_buf + signed_len, mac.data(), kWireTruncHmacBytes);
    }

    const size_t crc_input_len = signed_len + kWireTruncHmacBytes;
    const uint32_t crc = crypto::crc32_ieee(out_buf, crc_input_len);
    write_u32_le(out_buf + crc_input_len, crc);
    return total_len;
}

DecodeStatus decode_frame_impl(const uint8_t* raw,
                               size_t raw_len,
                               const std::array<uint8_t, kHmacKeyBytes>* raw_key,
                               const ids::crypto::PreparedHmacKey* prepared_key,
                               const std::array<uint8_t, kHmacKeyBytes>* aead_key,
                               bool require_aead,
                               ReplayGuard* replay_guard,
                               WireFrame& out_frame) noexcept {
    if (raw == nullptr || raw_len < (kWireHeaderBytes + kWireTrailerBytes)) {
        return DecodeStatus::kTooShort;
    }
    const uint8_t version = raw[2];
    if (read_u16_le(raw) != kWireMagic ||
        (version != kWireVersion && version != kWireAeadVersion)) {
        return DecodeStatus::kBadMagicOrVersion;
    }
    if (require_aead && version != kWireAeadVersion) {
        return DecodeStatus::kBadMagicOrVersion;
    }

    const uint16_t payload_len = read_u16_le(raw + 18);
    if (payload_len > kMaxWirePayloadBytes) {
        return DecodeStatus::kBadLength;
    }
    const size_t expected_len = kWireHeaderBytes + payload_len + kWireTrailerBytes;
    if (raw_len != expected_len) {
        return DecodeStatus::kBadLength;
    }

    const size_t signed_len = kWireHeaderBytes + payload_len;
    const size_t crc_input_len = signed_len + kWireTruncHmacBytes;
    const uint32_t expected_crc = crypto::crc32_ieee(raw, crc_input_len);
    const uint32_t actual_crc = read_u32_le(raw + crc_input_len);
    if (expected_crc != actual_crc) {
        return DecodeStatus::kBadCrc;
    }

    const uint16_t node_id = read_u16_le(raw + 4);
    const uint32_t seq_num = read_u32_le(raw + 6);
    const uint64_t ts_us = read_u64_le(raw + 10);

    out_frame.payload.fill(0U);
    if (version == kWireAeadVersion) {
        const uint8_t* key_ptr = (aead_key != nullptr)
                                     ? aead_key->data()
                                     : ((raw_key != nullptr) ? raw_key->data() : nullptr);
        if (key_ptr == nullptr) {
            return DecodeStatus::kBadHmac;
        }
        uint8_t nonce[crypto::kAeadNonceBytes]{};
        build_aead_nonce(node_id, seq_num, ts_us, nonce);
        if (!crypto::aead_chacha20_poly1305_decrypt(key_ptr,
                                                    nonce,
                                                    raw,
                                                    kWireHeaderBytes,
                                                    raw + kWireHeaderBytes,
                                                    payload_len,
                                                    raw + signed_len,
                                                    out_frame.payload.data())) {
            return DecodeStatus::kBadHmac;
        }
    } else {
        std::array<uint8_t, kSha256DigestBytes> calc_mac{};
        if (prepared_key != nullptr && prepared_key->initialized()) {
            prepared_key->compute(raw, signed_len, calc_mac);
        } else if (raw_key != nullptr) {
            crypto::hmac_sha256(raw_key->data(), raw_key->size(), raw, signed_len, calc_mac);
        } else {
            return DecodeStatus::kBadHmac;
        }
        if (!crypto::constant_time_equal(calc_mac.data(), raw + signed_len, kWireTruncHmacBytes)) {
            return DecodeStatus::kBadHmac;
        }
        if (payload_len > 0U) {
            std::memcpy(out_frame.payload.data(), raw + kWireHeaderBytes, payload_len);
        }
    }

    if (replay_guard != nullptr && !replay_guard->check_and_accept(node_id, seq_num)) {
        return DecodeStatus::kReplayRejected;
    }

    out_frame.msg_type = static_cast<WireMsgType>(raw[3]);
    out_frame.node_id = node_id;
    out_frame.seq_num = seq_num;
    out_frame.timestamp_us = ts_us;
    out_frame.payload_len = payload_len;
    return DecodeStatus::kOk;
}

} // namespace

size_t encode_frame(const WireFrame& frame,
                    const std::array<uint8_t, kHmacKeyBytes>& key,
                    uint8_t* out_buf,
                    size_t out_cap) noexcept {
    return encode_frame_impl(frame, &key, nullptr, nullptr, out_buf, out_cap);
}

size_t encode_frame(const WireFrame& frame,
                    const ids::crypto::PreparedHmacKey& prepared_key,
                    uint8_t* out_buf,
                    size_t out_cap) noexcept {
    return encode_frame_impl(frame, nullptr, &prepared_key, nullptr, out_buf, out_cap);
}

size_t encode_encrypted_frame(const WireFrame& frame,
                              const std::array<uint8_t, kHmacKeyBytes>& aead_key,
                              uint8_t* out_buf,
                              size_t out_cap) noexcept {
    return encode_frame_impl(frame, nullptr, nullptr, &aead_key, out_buf, out_cap);
}

DecodeStatus decode_frame(const uint8_t* raw,
                          size_t raw_len,
                          const std::array<uint8_t, kHmacKeyBytes>& key,
                          ReplayGuard* replay_guard,
                          WireFrame& out_frame) noexcept {
    return decode_frame_impl(raw, raw_len, &key, nullptr, &key, false, replay_guard, out_frame);
}

DecodeStatus decode_frame(const uint8_t* raw,
                          size_t raw_len,
                          const ids::crypto::PreparedHmacKey& prepared_key,
                          ReplayGuard* replay_guard,
                          WireFrame& out_frame,
                          const std::array<uint8_t, kHmacKeyBytes>* aead_key,
                          bool require_aead) noexcept {
    return decode_frame_impl(
        raw, raw_len, nullptr, &prepared_key, aead_key, require_aead, replay_guard, out_frame);
}

size_t cobs_encode(const uint8_t* input, size_t len, uint8_t* output, size_t out_cap) noexcept {
    if (input == nullptr || output == nullptr || out_cap < (len + 2U)) {
        return 0U;
    }
    size_t read_idx = 0U;
    size_t write_idx = 1U;
    size_t code_idx = 0U;
    uint8_t code = 1U;

    while (read_idx < len) {
        if (write_idx >= out_cap) {
            return 0U;
        }
        if (input[read_idx] == 0U) {
            output[code_idx] = code;
            code = 1U;
            code_idx = write_idx++;
            ++read_idx;
        } else {
            output[write_idx++] = input[read_idx++];
            ++code;
            if (code == 0xFFU) {
                output[code_idx] = code;
                code = 1U;
                code_idx = write_idx++;
            }
        }
    }
    if (code_idx >= out_cap) {
        return 0U;
    }
    output[code_idx] = code;
    return write_idx;
}

size_t cobs_decode(const uint8_t* input, size_t len, uint8_t* output, size_t out_cap) noexcept {
    if (input == nullptr || output == nullptr || len == 0U) {
        return 0U;
    }
    size_t read_idx = 0U;
    size_t write_idx = 0U;
    while (read_idx < len) {
        const uint8_t code = input[read_idx++];
        if (code == 0U) {
            return 0U;
        }
        for (uint8_t i = 1U; i < code; ++i) {
            if (read_idx >= len || write_idx >= out_cap) {
                return 0U;
            }
            const uint8_t b = input[read_idx++];
            if (b == 0U) {
                return 0U;
            }
            output[write_idx++] = b;
        }
        if (code < 0xFFU && read_idx < len) {
            if (write_idx >= out_cap) {
                return 0U;
            }
            output[write_idx++] = 0U;
        }
    }
    return write_idx;
}

uint16_t pack_command(const TelemetryCommand& cmd, uint8_t* out, size_t cap) noexcept {
    if (out == nullptr || cap < 24U) {
        return 0U;
    }
    write_f32_le(out + 0, cmd.linear_x);
    write_f32_le(out + 4, cmd.linear_y);
    write_f32_le(out + 8, cmd.linear_z);
    write_f32_le(out + 12, cmd.angular_x);
    write_f32_le(out + 16, cmd.angular_y);
    write_f32_le(out + 20, cmd.angular_z);
    return 24U;
}

bool unpack_command(const uint8_t* in,
                    size_t len,
                    uint64_t timestamp_us,
                    TelemetryCommand& out_cmd) noexcept {
    if (in == nullptr || len < 24U) {
        return false;
    }
    out_cmd.timestamp_us = timestamp_us;
    out_cmd.linear_x = read_f32_le(in + 0);
    out_cmd.linear_y = read_f32_le(in + 4);
    out_cmd.linear_z = read_f32_le(in + 8);
    out_cmd.angular_x = read_f32_le(in + 12);
    out_cmd.angular_y = read_f32_le(in + 16);
    out_cmd.angular_z = read_f32_le(in + 20);
    return true;
}

uint16_t pack_alert(const DetectionEvent& ev, uint8_t* out, size_t cap) noexcept {
    constexpr size_t kFixedBytes = 16U;
    constexpr size_t kDetailCap = 64U;
    if (out == nullptr || cap < (kFixedBytes + kDetailCap)) {
        return 0U;
    }
    out[0] = static_cast<uint8_t>(ev.attack_type);
    out[1] = static_cast<uint8_t>(ev.tier);
    out[2] = static_cast<uint8_t>(ev.severity);
    out[3] = 0U;
    write_f32_le(out + 4, ev.confidence);
    write_f32_le(out + 8, ev.metric_value);
    write_f32_le(out + 12, ev.threshold);
    std::memset(out + 16, 0, kDetailCap);
    for (size_t i = 0U; i < kDetailCap - 1U && ev.detail[i] != '\0'; ++i) {
        out[16U + i] = static_cast<uint8_t>(ev.detail[i]);
    }
    return static_cast<uint16_t>(kFixedBytes + kDetailCap);
}

bool unpack_alert(const uint8_t* in,
                  size_t len,
                  uint64_t timestamp_us,
                  DetectionEvent& out_ev) noexcept {
    if (in == nullptr || len < 80U) {
        return false;
    }
    out_ev = DetectionEvent{};
    out_ev.timestamp_us = timestamp_us;
    out_ev.attack_type = static_cast<AttackType>(in[0]);
    out_ev.tier = static_cast<DetectionTier>(in[1]);
    out_ev.severity = static_cast<Severity>(in[2]);
    out_ev.confidence = read_f32_le(in + 4);
    out_ev.metric_value = read_f32_le(in + 8);
    out_ev.threshold = read_f32_le(in + 12);
    for (size_t i = 0U; i < 63U && in[16U + i] != 0U; ++i) {
        out_ev.detail[i] = static_cast<char>(in[16U + i]);
    }
    out_ev.detail[63] = '\0';
    return true;
}

uint16_t pack_status(const EngineSnapshot& snap, uint8_t* out, size_t cap) noexcept {
    if (out == nullptr || cap < 36U) {
        return 0U;
    }
    out[0] = static_cast<uint8_t>(snap.state);
    out[1] = snap.sto_allow_actuators ? 1U : 0U;
    out[2] = 0U;
    out[3] = 0U;
    write_u32_le(out + 4, snap.cmd_rate_hz);
    write_u32_le(out + 8, snap.scan_rate_hz);
    write_u32_le(out + 12, snap.odom_rate_hz);
    write_u32_le(out + 16, snap.can_rate_hz);
    write_f32_le(out + 20, snap.last_chi2_score);
    write_f32_le(out + 24, snap.last_cusum_score);
    write_u64_le(out + 28, snap.total_alerts);
    return 36U;
}

bool unpack_status(const uint8_t* in, size_t len, EngineSnapshot& out_snap) noexcept {
    if (in == nullptr || len < 36U) {
        return false;
    }
    out_snap = EngineSnapshot{};
    out_snap.state = static_cast<IdsState>(in[0]);
    out_snap.sto_allow_actuators = (in[1] != 0U);
    out_snap.cmd_rate_hz = read_u32_le(in + 4);
    out_snap.scan_rate_hz = read_u32_le(in + 8);
    out_snap.odom_rate_hz = read_u32_le(in + 12);
    out_snap.can_rate_hz = read_u32_le(in + 16);
    out_snap.last_chi2_score = read_f32_le(in + 20);
    out_snap.last_cusum_score = read_f32_le(in + 24);
    out_snap.total_alerts = read_u64_le(in + 28);
    return true;
}

uint16_t pack_can_frame(const CanFrame& frame, uint8_t* out, size_t cap) noexcept {
    if (out == nullptr || cap < 14U || frame.dlc > 8U) {
        return 0U;
    }
    write_u32_le(out + 0, frame.can_id);
    out[4] = frame.dlc;
    out[5] = static_cast<uint8_t>((frame.extended_id ? 1U : 0U) | (frame.rtr ? 2U : 0U));
    std::memcpy(out + 6, frame.data.data(), 8U);
    return 14U;
}

bool unpack_can_frame(const uint8_t* in,
                      size_t len,
                      uint64_t timestamp_us,
                      CanFrame& out_frame) noexcept {
    if (in == nullptr || len < 14U || in[4] > 8U) {
        return false;
    }
    out_frame = CanFrame{};
    out_frame.timestamp_us = timestamp_us;
    out_frame.can_id = read_u32_le(in + 0);
    out_frame.dlc = in[4];
    out_frame.extended_id = ((in[5] & 1U) != 0U);
    out_frame.rtr = ((in[5] & 2U) != 0U);
    std::memcpy(out_frame.data.data(), in + 6, 8U);
    return true;
}

uint16_t pack_session_sync(uint32_t boot_epoch,
                           uint32_t start_seq,
                           uint64_t nonce,
                           uint8_t* out,
                           size_t cap) noexcept {
    if (out == nullptr || cap < 16U) {
        return 0U;
    }
    write_u32_le(out + 0, boot_epoch);
    write_u32_le(out + 4, start_seq);
    write_u64_le(out + 8, nonce);
    return 16U;
}

bool unpack_session_sync(const uint8_t* in,
                         size_t len,
                         uint32_t& out_boot_epoch,
                         uint32_t& out_start_seq,
                         uint64_t& out_nonce) noexcept {
    if (in == nullptr || len < 16U) {
        return false;
    }
    out_boot_epoch = read_u32_le(in + 0);
    out_start_seq = read_u32_le(in + 4);
    out_nonce = read_u64_le(in + 8);
    return true;
}

uint16_t pack_challenge(uint16_t target_node_id,
                        uint16_t challenger_node_id,
                        uint64_t nonce,
                        uint8_t* out,
                        size_t cap) noexcept {
    if (out == nullptr || cap < 12U) {
        return 0U;
    }
    write_u16_le(out + 0, target_node_id);
    write_u16_le(out + 2, challenger_node_id);
    write_u64_le(out + 4, nonce);
    return 12U;
}

bool unpack_challenge(const uint8_t* in,
                      size_t len,
                      uint16_t& out_target_node_id,
                      uint16_t& out_challenger_node_id,
                      uint64_t& out_nonce) noexcept {
    if (in == nullptr || len < 12U) {
        return false;
    }
    out_target_node_id = read_u16_le(in + 0);
    out_challenger_node_id = read_u16_le(in + 2);
    out_nonce = read_u64_le(in + 4);
    return true;
}

} // namespace ids::wire
