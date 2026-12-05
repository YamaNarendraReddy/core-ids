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
}

bool ReplayGuard::check_and_accept(uint16_t node_id, uint32_t seq_num) noexcept {
    if (seq_num == 0U) {
        return false;
    }
    size_t free_idx = kMaxTrackedNodes;
    for (size_t i = 0U; i < kMaxTrackedNodes; ++i) {
        if (entries_[i].used) {
            if (entries_[i].node_id == node_id) {
                if (seq_num <= entries_[i].last_seq) {
                    return false;
                }
                entries_[i].last_seq = seq_num;
                return true;
            }
        } else if (free_idx == kMaxTrackedNodes) {
            free_idx = i;
        }
    }
    if (free_idx < kMaxTrackedNodes) {
        entries_[free_idx] = Entry{node_id, seq_num, true};
        return true;
    }
    // Bounded eviction of slot 0 only when >16 distinct node IDs are tracked.
    entries_[0] = Entry{node_id, seq_num, true};
    return true;
}

size_t encode_frame(const WireFrame& frame,
                    const std::array<uint8_t, kHmacKeyBytes>& key,
                    uint8_t* out_buf,
                    size_t out_cap) noexcept {
    if (out_buf == nullptr || frame.payload_len > kMaxWirePayloadBytes) {
        return 0U;
    }
    const size_t total_len = kWireHeaderBytes + frame.payload_len + kWireTrailerBytes;
    if (out_cap < total_len) {
        return 0U;
    }

    write_u16_le(out_buf, kWireMagic);
    out_buf[2] = kWireVersion;
    out_buf[3] = static_cast<uint8_t>(frame.msg_type);
    write_u16_le(out_buf + 4, frame.node_id);
    write_u32_le(out_buf + 6, frame.seq_num);
    write_u64_le(out_buf + 10, frame.timestamp_us);
    write_u16_le(out_buf + 18, frame.payload_len);

    if (frame.payload_len > 0U) {
        std::memcpy(out_buf + kWireHeaderBytes, frame.payload.data(), frame.payload_len);
    }

    const size_t signed_len = kWireHeaderBytes + frame.payload_len;
    std::array<uint8_t, kSha256DigestBytes> mac{};
    crypto::hmac_sha256(key.data(), key.size(), out_buf, signed_len, mac);
    std::memcpy(out_buf + signed_len, mac.data(), kWireTruncHmacBytes);

    const size_t crc_input_len = signed_len + kWireTruncHmacBytes;
    const uint32_t crc = crypto::crc32_ieee(out_buf, crc_input_len);
    write_u32_le(out_buf + crc_input_len, crc);
    return total_len;
}

DecodeStatus decode_frame(const uint8_t* raw,
                          size_t raw_len,
                          const std::array<uint8_t, kHmacKeyBytes>& key,
                          ReplayGuard* replay_guard,
                          WireFrame& out_frame) noexcept {
    if (raw == nullptr || raw_len < (kWireHeaderBytes + kWireTrailerBytes)) {
        return DecodeStatus::kTooShort;
    }
    if (read_u16_le(raw) != kWireMagic || raw[2] != kWireVersion) {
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

    std::array<uint8_t, kSha256DigestBytes> calc_mac{};
    crypto::hmac_sha256(key.data(), key.size(), raw, signed_len, calc_mac);
    if (!crypto::constant_time_equal(calc_mac.data(), raw + signed_len, kWireTruncHmacBytes)) {
        return DecodeStatus::kBadHmac;
    }

    const uint16_t node_id = read_u16_le(raw + 4);
    const uint32_t seq_num = read_u32_le(raw + 6);
    if (replay_guard != nullptr && !replay_guard->check_and_accept(node_id, seq_num)) {
        return DecodeStatus::kReplayRejected;
    }

    out_frame.msg_type = static_cast<WireMsgType>(raw[3]);
    out_frame.node_id = node_id;
    out_frame.seq_num = seq_num;
    out_frame.timestamp_us = read_u64_le(raw + 10);
    out_frame.payload_len = payload_len;
    out_frame.payload.fill(0U);
    if (payload_len > 0U) {
        std::memcpy(out_frame.payload.data(), raw + kWireHeaderBytes, payload_len);
    }
    return DecodeStatus::kOk;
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

} // namespace ids::wire
