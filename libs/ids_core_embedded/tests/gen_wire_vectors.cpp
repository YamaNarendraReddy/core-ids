// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_embedded/ids_engine.hpp"
#include "ids_embedded/sha256_hmac.hpp"
#include "ids_embedded/wire_protocol.hpp"

#include <array>
#include <cstdio>
#include <cstring>
#include <limits>

namespace {

void encode_cobs_hex(const ids::wire::WireFrame& frame,
                     const std::array<uint8_t, ids::kHmacKeyBytes>& key,
                     char* out_hex,
                     size_t out_cap) {
    std::array<uint8_t, ids::wire::kMaxWireFrameBytes> raw{};
    const size_t raw_len = ids::wire::encode_frame(frame, key, raw.data(), raw.size());
    std::array<uint8_t, ids::wire::kMaxCobsFrameBytes> cobs{};
    const size_t cobs_len = ids::wire::cobs_encode(raw.data(), raw_len, cobs.data(), cobs.size());
    cobs[cobs_len] = 0x00U;
    ids::crypto::bytes_to_hex(cobs.data(), cobs_len + 1U, out_hex, out_cap);
}

void emit_esp32sim_hex(double sim_sec,
                       const ids::wire::WireFrame& frame,
                       const std::array<uint8_t, ids::kHmacKeyBytes>& key) {
    std::array<char, (ids::wire::kMaxCobsFrameBytes * 2U) + 4U> hex{};
    encode_cobs_hex(frame, key, hex.data(), hex.size());
    std::printf("%.2f uart0 HEX:%s\n", sim_sec, hex.data());
}

void emit_sensorless_step(const char* label,
                          const char* mode,
                          const ids::wire::WireFrame& frame,
                          const std::array<uint8_t, ids::kHmacKeyBytes>& key) {
    std::array<char, (ids::wire::kMaxCobsFrameBytes * 2U) + 4U> hex{};
    encode_cobs_hex(frame, key, hex.data(), hex.size());
    std::printf("%s|%s|%s\n", label, mode, hex.data());
}

} // namespace

int main(int argc, char** argv) {
    const bool raw_uart_hex = (argc > 1 && std::strcmp(argv[1], "--raw-hex") == 0);
    const bool full_sensorless = (argc > 1 && std::strcmp(argv[1], "--full-sensorless") == 0);
    const ids::IdsConfig cfg{};

    if (full_sensorless) {
        ids::wire::WireFrame f{};
        f.node_id = 1U;
        uint32_t seq = 1U;
        auto wrong_key = cfg.hmac_key;
        wrong_key[0] ^= 0xAAU;

        // 1. Authenticated ARM -> STO ON
        f.msg_type = ids::wire::WireMsgType::kArm;
        f.seq_num = seq++;
        f.timestamp_us = 100000ULL;
        f.payload_len = 0U;
        emit_sensorless_step("ARM", "HEX", f, cfg.hmac_key);

        // 2. Normal velocity command -> MONITORING stays STO ON
        f.msg_type = ids::wire::WireMsgType::kCommandSample;
        f.seq_num = seq++;
        f.timestamp_us = 200000ULL;
        f.payload_len = ids::wire::pack_command(
            ids::TelemetryCommand{200000ULL, 0.45F, 0.0F, 0.0F, 0.0F, 0.0F, 0.1F},
            f.payload.data(), f.payload.size());
        emit_sensorless_step("NORM_CMD", "HEX", f, cfg.hmac_key);

        // 3. Valid CAN frame (ID 0x101, DLC 8) -> MONITORING stays STO ON
        f.msg_type = ids::wire::WireMsgType::kCanFrame;
        f.seq_num = seq++;
        f.timestamp_us = 300000ULL;
        f.payload_len = ids::wire::pack_can_frame(
            ids::CanFrame{300000ULL, 0x101U, 8U, false, false, {1, 2, 3, 4, 5, 6, 7, 8}},
            f.payload.data(), f.payload.size());
        emit_sensorless_step("NORM_CAN", "HEX", f, cfg.hmac_key);

        // 4. Native binary COBS packet (0x00-delimited heartbeat) -> MONITORING stays STO ON
        f.msg_type = ids::wire::WireMsgType::kHeartbeat;
        f.seq_num = seq++;
        f.timestamp_us = 400000ULL;
        f.payload_len = 0U;
        emit_sensorless_step("BIN_COBS_HB", "BIN", f, cfg.hmac_key);
        const auto replay_victim = f; // seq=4 cached for replay test

        // 5. Forged HMAC signature burst -> WIRE_AUTH_FAIL after the configured
        //    threshold (8 failures / 5 s) -> SAFE_STOP (STO OFF). A single
        //    forged frame is intentionally ignored to prevent unauthenticated DoS.
        f.msg_type = ids::wire::WireMsgType::kCommandSample;
        for (uint32_t i = 0U; i < 8U; ++i) {
            f.seq_num = seq + i; // Rejected by HMAC before ReplayGuard updates.
            f.timestamp_us = 500000ULL + static_cast<uint64_t>(i) * 10000ULL;
            f.payload_len = ids::wire::pack_command(
                ids::TelemetryCommand{500000ULL, 0.25F, 0.0F, 0.0F, 0.0F, 0.0F, 0.0F},
                f.payload.data(), f.payload.size());
            emit_sensorless_step("ATK_BAD_HMAC", "HEX", f, wrong_key);
        }

        // 6. REARM -> STO ON
        f.msg_type = ids::wire::WireMsgType::kRearm;
        f.seq_num = seq++;
        f.payload_len = 0U;
        emit_sensorless_step("REARM_1", "HEX", f, cfg.hmac_key);

        // 7. Replay stale seq=4 -> WIRE_REPLAY -> SAFE_STOP (STO OFF)
        emit_sensorless_step("ATK_REPLAY", "HEX", replay_victim, cfg.hmac_key);

        // 8. REARM -> STO ON
        f.msg_type = ids::wire::WireMsgType::kRearm;
        f.seq_num = seq++;
        f.payload_len = 0U;
        emit_sensorless_step("REARM_2", "HEX", f, cfg.hmac_key);

        // 9. Overspeed breach (4.50 m/s > 1.00 m/s) -> ROGUE_BOUNDS -> SAFE_STOP (STO OFF)
        f.msg_type = ids::wire::WireMsgType::kCommandSample;
        f.seq_num = seq++;
        f.payload_len = ids::wire::pack_command(
            ids::TelemetryCommand{700000ULL, 4.50F, 0.0F, 0.0F, 0.0F, 0.0F, 0.0F},
            f.payload.data(), f.payload.size());
        emit_sensorless_step("ATK_OVERSPEED", "HEX", f, cfg.hmac_key);

        // 10. REARM -> STO ON
        f.msg_type = ids::wire::WireMsgType::kRearm;
        f.seq_num = seq++;
        f.payload_len = 0U;
        emit_sensorless_step("REARM_3", "HEX", f, cfg.hmac_key);

        // 11. NaN injection -> ROGUE_BOUNDS (non-finite) -> SAFE_STOP (STO OFF)
        f.msg_type = ids::wire::WireMsgType::kCommandSample;
        f.seq_num = seq++;
        f.payload_len = ids::wire::pack_command(
            ids::TelemetryCommand{800000ULL, std::numeric_limits<float>::quiet_NaN(), 0.0F, 0.0F, 0.0F, 0.0F, 0.0F},
            f.payload.data(), f.payload.size());
        emit_sensorless_step("ATK_NAN", "HEX", f, cfg.hmac_key);

        // 12. REARM -> STO ON
        f.msg_type = ids::wire::WireMsgType::kRearm;
        f.seq_num = seq++;
        f.payload_len = 0U;
        emit_sensorless_step("REARM_4", "HEX", f, cfg.hmac_key);

        // 13. Unauthorized CAN ID 0x666 -> CAN_UNAUTH_ID -> SAFE_STOP (STO OFF)
        f.msg_type = ids::wire::WireMsgType::kCanFrame;
        f.seq_num = seq++;
        f.payload_len = ids::wire::pack_can_frame(
            ids::CanFrame{900000ULL, 0x666U, 8U, false, false, {0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0}},
            f.payload.data(), f.payload.size());
        emit_sensorless_step("ATK_CAN_UNAUTH", "HEX", f, cfg.hmac_key);

        // 14. REARM -> STO ON
        f.msg_type = ids::wire::WireMsgType::kRearm;
        f.seq_num = seq++;
        f.payload_len = 0U;
        emit_sensorless_step("REARM_5", "HEX", f, cfg.hmac_key);

        // 15. CAN DLC mismatch (ID 0x101 with DLC=3) -> CAN_DLC_MISMATCH -> SAFE_STOP (STO OFF)
        f.msg_type = ids::wire::WireMsgType::kCanFrame;
        f.seq_num = seq++;
        f.payload_len = ids::wire::pack_can_frame(
            ids::CanFrame{1000000ULL, 0x101U, 3U, false, false, {1, 2, 3, 0, 0, 0, 0, 0}},
            f.payload.data(), f.payload.size());
        emit_sensorless_step("ATK_CAN_DLC", "HEX", f, cfg.hmac_key);

        // 16. REARM -> STO ON
        f.msg_type = ids::wire::WireMsgType::kRearm;
        f.seq_num = seq++;
        f.payload_len = 0U;
        emit_sensorless_step("REARM_6", "HEX", f, cfg.hmac_key);

        // 17. High-rate DoS flood (>100 Hz) via compact binary COBS packets -> DOS_RATE -> SAFE_STOP
        for (int i = 0; i < 120; ++i) {
            f.msg_type = ids::wire::WireMsgType::kCommandSample;
            f.seq_num = seq++;
            f.payload_len = ids::wire::pack_command(
                ids::TelemetryCommand{1100000ULL + static_cast<uint64_t>(i) * 1000ULL,
                                      0.20F, 0.0F, 0.0F, 0.0F, 0.0F, 0.0F},
                f.payload.data(), f.payload.size());
            emit_sensorless_step("ATK_DOS_BURST", "BIN", f, cfg.hmac_key);
        }

        // 18. Final REARM -> STO ON (then script waits >1.5s to confirm WATCHDOG_TIMEOUT -> STO OFF)
        f.msg_type = ids::wire::WireMsgType::kRearm;
        f.seq_num = seq++;
        f.payload_len = 0U;
        emit_sensorless_step("REARM_FINAL", "HEX", f, cfg.hmac_key);

        // 19. Dedicated keepalive frames on node_id=99 so visual dwell holds never trip watchdog early
        ids::wire::WireFrame ka{};
        ka.node_id = 99U;
        ka.msg_type = ids::wire::WireMsgType::kHeartbeat;
        ka.payload_len = 0U;
        for (uint32_t k = 1U; k <= 32U; ++k) {
            ka.seq_num = k;
            ka.timestamp_us = static_cast<uint64_t>(k) * 500000ULL;
            emit_sensorless_step("KEEPALIVE", "HEX", ka, cfg.hmac_key);
        }
        return 0;
    }

    if (raw_uart_hex) {
        // Emit 5 sequential COBS packets as plain hex lines (for QEMU / pipe testing)
        ids::wire::WireFrame f{};
        f.node_id = 1U;

        auto print_raw = [&](const ids::wire::WireFrame& wf, const std::array<uint8_t, ids::kHmacKeyBytes>& k) {
            std::array<uint8_t, ids::wire::kMaxWireFrameBytes> raw{};
            const size_t raw_len = ids::wire::encode_frame(wf, k, raw.data(), raw.size());
            std::array<uint8_t, ids::wire::kMaxCobsFrameBytes> cobs{};
            const size_t cobs_len = ids::wire::cobs_encode(raw.data(), raw_len, cobs.data(), cobs.size());
            cobs[cobs_len] = 0x00U;
            std::array<char, (ids::wire::kMaxCobsFrameBytes * 2U) + 4U> hex{};
            ids::crypto::bytes_to_hex(cobs.data(), cobs_len + 1U, hex.data(), hex.size());
            std::printf("HEX:%s\n", hex.data());
        };

        // 1. ARM
        f.msg_type = ids::wire::WireMsgType::kArm;
        f.seq_num = 1U;
        f.timestamp_us = 100000ULL;
        print_raw(f, cfg.hmac_key);

        // 2. Valid velocity
        f.msg_type = ids::wire::WireMsgType::kCommandSample;
        f.seq_num = 2U;
        f.timestamp_us = 200000ULL;
        f.payload_len = ids::wire::pack_command(
            ids::TelemetryCommand{200000ULL, 0.5F, 0.0F, 0.0F, 0.0F, 0.0F, 0.1F},
            f.payload.data(), f.payload.size());
        print_raw(f, cfg.hmac_key);

        // 3. Replay seq=2
        print_raw(f, cfg.hmac_key);

        // 4. Re-arm seq=3
        f.msg_type = ids::wire::WireMsgType::kRearm;
        f.seq_num = 3U;
        f.payload_len = 0U;
        print_raw(f, cfg.hmac_key);

        // 5. Rogue velocity breach seq=4
        f.msg_type = ids::wire::WireMsgType::kCommandSample;
        f.seq_num = 4U;
        f.payload_len = ids::wire::pack_command(
            ids::TelemetryCommand{400000ULL, 4.5F, 0.0F, 0.0F, 0.0F, 0.0F, 0.0F},
            f.payload.data(), f.payload.size());
        print_raw(f, cfg.hmac_key);

        // 6. Re-arm seq=5, then host goes silent so watchdog trips
        f.msg_type = ids::wire::WireMsgType::kRearm;
        f.seq_num = 5U;
        f.payload_len = 0U;
        print_raw(f, cfg.hmac_key);
        return 0;
    }

    // Generate complete esp32sim action script timeline
    ids::wire::WireFrame f{};
    f.node_id = 1U;

    // t=1.20s: Authenticated ARM -> STO goes HIGH (1)
    f.msg_type = ids::wire::WireMsgType::kArm;
    f.seq_num = 1U;
    f.timestamp_us = 1200000ULL;
    emit_esp32sim_hex(1.20, f, cfg.hmac_key);

    // t=1.50s: Valid velocity command (0.45 m/s) -> MONITORING, STO stays HIGH
    f.msg_type = ids::wire::WireMsgType::kCommandSample;
    f.seq_num = 2U;
    f.timestamp_us = 1500000ULL;
    f.payload_len = ids::wire::pack_command(
        ids::TelemetryCommand{1500000ULL, 0.45F, 0.0F, 0.0F, 0.0F, 0.0F, 0.2F},
        f.payload.data(), f.payload.size());
    emit_esp32sim_hex(1.50, f, cfg.hmac_key);

    // t=1.90s: Replay attack (same seq=2!) -> WIRE_REPLAY alert, STO drops LOW (0)
    emit_esp32sim_hex(1.90, f, cfg.hmac_key);

    // t=2.30s: Authenticated REARM (seq=3) -> MONITORING, STO goes HIGH (1)
    f.msg_type = ids::wire::WireMsgType::kRearm;
    f.seq_num = 3U;
    f.payload_len = 0U;
    f.timestamp_us = 2300000ULL;
    emit_esp32sim_hex(2.30, f, cfg.hmac_key);

    // t=2.70s..2.84s: Forged HMAC burst (wrong key). A single forged frame is
    // ignored; the 8th within the 5 s window trips WIRE_AUTH_FAIL, STO drops LOW.
    auto wrong_key = cfg.hmac_key;
    wrong_key[0] ^= 0xAAU;
    f.msg_type = ids::wire::WireMsgType::kCommandSample;
    for (uint32_t i = 0U; i < 8U; ++i) {
        f.seq_num = 4U + i;
        f.timestamp_us = 2700000ULL + static_cast<uint64_t>(i) * 20000ULL;
        f.payload_len = ids::wire::pack_command(
            ids::TelemetryCommand{2700000ULL, 0.30F, 0.0F, 0.0F, 0.0F, 0.0F, 0.0F},
            f.payload.data(), f.payload.size());
        emit_esp32sim_hex(2.70 + (0.02 * static_cast<double>(i)), f, wrong_key);
    }

    // t=3.10s: Authenticated REARM (seq=5) -> MONITORING, STO goes HIGH (1)
    f.msg_type = ids::wire::WireMsgType::kRearm;
    f.seq_num = 5U;
    f.payload_len = 0U;
    f.timestamp_us = 3100000ULL;
    emit_esp32sim_hex(3.10, f, cfg.hmac_key);

    // t=3.50s: Rogue kinematic hijack (seq=6, linear_x = 3.8 m/s > 1.0) -> ROGUE_BOUNDS, STO drops LOW
    f.msg_type = ids::wire::WireMsgType::kCommandSample;
    f.seq_num = 6U;
    f.timestamp_us = 3500000ULL;
    f.payload_len = ids::wire::pack_command(
        ids::TelemetryCommand{3500000ULL, 3.80F, 0.0F, 0.0F, 0.0F, 0.0F, 0.0F},
        f.payload.data(), f.payload.size());
    emit_esp32sim_hex(3.50, f, cfg.hmac_key);

    // t=3.90s: Authenticated REARM (seq=7) -> MONITORING, STO goes HIGH (1), then silence until t=6.2s triggers WATCHDOG_TIMEOUT!
    f.msg_type = ids::wire::WireMsgType::kRearm;
    f.seq_num = 7U;
    f.payload_len = 0U;
    f.timestamp_us = 3900000ULL;
    emit_esp32sim_hex(3.90, f, cfg.hmac_key);

    std::printf("6.20 stop\n");
    return 0;
}
