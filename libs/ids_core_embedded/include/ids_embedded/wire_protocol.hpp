// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef IDS_EMBEDDED_WIRE_PROTOCOL_HPP
#define IDS_EMBEDDED_WIRE_PROTOCOL_HPP

#include "ids_embedded/sha256_hmac.hpp"
#include "ids_embedded/types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

#ifndef IDS_WIRE_MAX_TRACKED_NODES
#if defined(ESP_PLATFORM) || defined(ARDUINO)
#define IDS_WIRE_MAX_TRACKED_NODES 8U
#else
#define IDS_WIRE_MAX_TRACKED_NODES 16U
#endif
#endif

namespace ids::wire {

inline constexpr uint16_t kWireMagic = 0x4944U; // "ID"
inline constexpr uint8_t kWireVersion = 1U;
inline constexpr uint8_t kWireAeadVersion = 2U; // RFC 8439 ChaCha20-Poly1305 encrypted payload
inline constexpr size_t kWireHeaderBytes = 20U;
inline constexpr size_t kMaxWirePayloadBytes = 96U;
inline constexpr size_t kWireTrailerBytes = kWireTruncHmacBytes + 4U; // 16B HMAC + 4B CRC32
inline constexpr size_t kMaxWireFrameBytes = kWireHeaderBytes + kMaxWirePayloadBytes + kWireTrailerBytes;
inline constexpr size_t kMaxCobsFrameBytes = 160U;

enum class WireMsgType : uint8_t {
    kHeartbeat = 1U,
    kCommandSample = 2U,
    kOdomSample = 3U,
    kImuSample = 4U,
    kCanFrame = 5U,
    kAlert = 6U,
    kArm = 7U,
    kSafeStop = 8U,
    kRearm = 9U,
    kStatusReport = 10U,
    kSessionSync = 11U,
    kChallenge = 12U,
    kChallengeAck = 13U
};

enum class DecodeStatus : uint8_t {
    kOk = 0U,
    kTooShort = 1U,
    kBadMagicOrVersion = 2U,
    kBadLength = 3U,
    kBadCrc = 4U,
    kBadHmac = 5U,
    kReplayRejected = 6U
};

struct WireFrame {
    WireMsgType msg_type{WireMsgType::kHeartbeat};
    uint16_t node_id{0U};
    uint32_t seq_num{0U};
    uint64_t timestamp_us{0U};
    uint16_t payload_len{0U};
    std::array<uint8_t, kMaxWirePayloadBytes> payload{};
};

class ReplayGuard {
public:
    static constexpr size_t kMaxTrackedNodes = static_cast<size_t>(IDS_WIRE_MAX_TRACKED_NODES);

    void reset() noexcept;
    [[nodiscard]] bool check_and_accept(uint16_t node_id, uint32_t seq_num) noexcept;
    [[nodiscard]] bool try_advance_epoch(uint16_t node_id, uint32_t boot_epoch, uint32_t seq_num) noexcept;
    void resync_node(uint16_t node_id, uint32_t boot_epoch, uint32_t last_seq) noexcept;

private:
    struct Entry {
        uint16_t node_id{0U};
        uint32_t boot_epoch{0U};
        uint32_t last_seq{0U};
        uint32_t window_mask{0U};
        uint32_t lru_tick{0U};
        bool used{false};
    };
    std::array<Entry, kMaxTrackedNodes> entries_{};
    uint32_t access_counter_{0U};
};

// Encodes and authenticates a WireFrame into out_buf. Returns encoded length (0 on invalid input).
[[nodiscard]] size_t encode_frame(const WireFrame& frame,
                                  const std::array<uint8_t, kHmacKeyBytes>& key,
                                  uint8_t* out_buf,
                                  size_t out_cap) noexcept;
[[nodiscard]] size_t encode_frame(const WireFrame& frame,
                                  const ids::crypto::PreparedHmacKey& prepared_key,
                                  uint8_t* out_buf,
                                  size_t out_cap) noexcept;
[[nodiscard]] size_t encode_encrypted_frame(const WireFrame& frame,
                                            const std::array<uint8_t, kHmacKeyBytes>& aead_key,
                                            uint8_t* out_buf,
                                            size_t out_cap) noexcept;

// Decodes, verifies CRC32 & HMAC-SHA256, and optionally checks monotonic seq_num via ReplayGuard.
[[nodiscard]] DecodeStatus decode_frame(const uint8_t* raw,
                                        size_t raw_len,
                                        const std::array<uint8_t, kHmacKeyBytes>& key,
                                        ReplayGuard* replay_guard,
                                        WireFrame& out_frame) noexcept;
[[nodiscard]] DecodeStatus decode_frame(const uint8_t* raw,
                                        size_t raw_len,
                                        const ids::crypto::PreparedHmacKey& prepared_key,
                                        ReplayGuard* replay_guard,
                                        WireFrame& out_frame,
                                        const std::array<uint8_t, kHmacKeyBytes>* aead_key = nullptr,
                                        bool require_aead = false) noexcept;

// COBS framing for delimiter-safe (0x00) UART / serial transport (zero heap).
[[nodiscard]] size_t cobs_encode(const uint8_t* input,
                                 size_t len,
                                 uint8_t* output,
                                 size_t out_cap) noexcept;
[[nodiscard]] size_t cobs_decode(const uint8_t* input,
                                 size_t len,
                                 uint8_t* output,
                                 size_t out_cap) noexcept;

template <size_t MaxFrame = kMaxCobsFrameBytes>
class CobsStreamDecoder {
public:
    void reset() noexcept {
        len_ = 0U;
        overflow_ = false;
    }

    // Feed 1 byte from UART ISR/RX. Returns decoded raw length (> 0) when a complete valid packet ends at 0x00.
    [[nodiscard]] size_t feed_byte(uint8_t byte, uint8_t* out_raw, size_t out_cap) noexcept {
        if (byte == 0x00U) {
            if (overflow_ || len_ == 0U) {
                reset();
                return 0U;
            }
            const size_t decoded = cobs_decode(buf_.data(), len_, out_raw, out_cap);
            reset();
            return decoded;
        }
        if (overflow_) {
            return 0U;
        }
        if (len_ >= MaxFrame) {
            overflow_ = true;
            return 0U;
        }
        buf_[len_++] = byte;
        return 0U;
    }

private:
    std::array<uint8_t, MaxFrame> buf_{};
    size_t len_{0U};
    bool overflow_{false};
};

// Typed little-endian payload codecs (safe across ARM/Xtensa/x86).
[[nodiscard]] uint16_t pack_command(const TelemetryCommand& cmd,
                                    uint8_t* out,
                                    size_t cap) noexcept;
[[nodiscard]] bool unpack_command(const uint8_t* in,
                                  size_t len,
                                  uint64_t timestamp_us,
                                  TelemetryCommand& out_cmd) noexcept;

[[nodiscard]] uint16_t pack_alert(const DetectionEvent& ev,
                                  uint8_t* out,
                                  size_t cap) noexcept;
[[nodiscard]] bool unpack_alert(const uint8_t* in,
                                size_t len,
                                uint64_t timestamp_us,
                                DetectionEvent& out_ev) noexcept;

[[nodiscard]] uint16_t pack_status(const EngineSnapshot& snap,
                                   uint8_t* out,
                                   size_t cap) noexcept;
[[nodiscard]] bool unpack_status(const uint8_t* in,
                                 size_t len,
                                 EngineSnapshot& out_snap) noexcept;

[[nodiscard]] uint16_t pack_can_frame(const CanFrame& frame,
                                      uint8_t* out,
                                      size_t cap) noexcept;
[[nodiscard]] bool unpack_can_frame(const uint8_t* in,
                                    size_t len,
                                    uint64_t timestamp_us,
                                    CanFrame& out_frame) noexcept;

[[nodiscard]] uint16_t pack_session_sync(uint32_t boot_epoch,
                                         uint32_t start_seq,
                                         uint64_t nonce,
                                         uint8_t* out,
                                         size_t cap) noexcept;
[[nodiscard]] bool unpack_session_sync(const uint8_t* in,
                                       size_t len,
                                       uint32_t& out_boot_epoch,
                                       uint32_t& out_start_seq,
                                       uint64_t& out_nonce) noexcept;

[[nodiscard]] uint16_t pack_challenge(uint16_t target_node_id,
                                      uint16_t challenger_node_id,
                                      uint64_t nonce,
                                      uint8_t* out,
                                      size_t cap) noexcept;
[[nodiscard]] bool unpack_challenge(const uint8_t* in,
                                    size_t len,
                                    uint16_t& out_target_node_id,
                                    uint16_t& out_challenger_node_id,
                                    uint64_t& out_nonce) noexcept;

} // namespace ids::wire

#endif // IDS_EMBEDDED_WIRE_PROTOCOL_HPP
