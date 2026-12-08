// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_embedded/ids_engine.hpp"
#include "ids_embedded/sha256_hmac.hpp"
#include "ids_embedded/wire_protocol.hpp"
#include "mmio_bcm2837.hpp"

#include <array>
#include <cstring>

namespace {

constexpr uint32_t kStoPin = 16U;
constexpr uint32_t kAlertLedPin = 21U;

ids::IdsEngine g_engine;
ids::wire::CobsStreamDecoder<> g_uart_rx;

void print_u64(uint64_t val) noexcept {
    char buf[24]{};
    size_t idx = 0U;
    if (val == 0ULL) {
        bcm2837::Pl011Uart::putc('0');
        return;
    }
    while (val > 0ULL && idx < sizeof(buf)) {
        buf[idx++] = static_cast<char>('0' + (val % 10ULL));
        val /= 10ULL;
    }
    while (idx > 0U) {
        bcm2837::Pl011Uart::putc(buf[--idx]);
    }
}

void log_state(const char* prefix, ids::IdsState st, bool sto, uint64_t alerts) noexcept {
    bcm2837::Pl011Uart::puts("[IDS-RPI3-BM] ");
    bcm2837::Pl011Uart::puts(prefix);
    bcm2837::Pl011Uart::puts(" state=");
    bcm2837::Pl011Uart::puts(ids::to_string(st));
    bcm2837::Pl011Uart::puts(" sto=");
    bcm2837::Pl011Uart::putc(sto ? '1' : '0');
    bcm2837::Pl011Uart::puts(" alerts=");
    print_u64(alerts);
    bcm2837::Pl011Uart::puts("\n");
}

} // namespace

extern "C" void kernel_main() noexcept {
    bcm2837::Pl011Uart::init();
    bcm2837::GpioSto::init_output(kStoPin);
    bcm2837::GpioSto::init_output(kAlertLedPin);

    ids::IdsConfig cfg{};
    cfg.platform = ids::PlatformKind::kGroundAgv;
    cfg.require_heartbeat = true;
    cfg.heartbeat_timeout_us = 1500000ULL;
    g_engine.configure(cfg);
    g_engine.reset(1U);

    bcm2837::Pl011Uart::puts("=== RPi3 Baremetal AArch64 IDS (BCM2837 MMIO) Ready ===\n");
    log_state("BOOT", g_engine.state(), g_engine.sto_allow_actuators(), 0U);

    std::array<char, 384> ascii_line{};
    size_t ascii_len = 0U;
    std::array<uint8_t, ids::wire::kMaxWireFrameBytes> raw_out{};
    ids::IdsState prev_state = g_engine.state();
    uint64_t last_hb_kick_us = bcm2837::read_monotonic_us();

    while (true) {
        const uint64_t now_us = bcm2837::read_monotonic_us();

        // Kick hardware watchdog periodically while loop is responsive
        if ((now_us - last_hb_kick_us) >= 200000ULL) {
            bcm2837::kick_hw_watchdog();
            last_hb_kick_us = now_us;
        }

        uint8_t byte = 0U;
        while (bcm2837::Pl011Uart::try_getc(byte)) {
            if (byte == '\n' || byte == '\r') {
                if (ascii_len > 4U && std::strncmp(ascii_line.data(), "HEX:", 4U) == 0) {
                    const char* hex_ptr = ascii_line.data() + 4U;
                    const size_t hex_len = ascii_len - 4U;
                    std::array<uint8_t, ids::wire::kMaxCobsFrameBytes> cobs_bytes{};
                    const size_t byte_len = hex_len / 2U;
                    if (byte_len > 0U && byte_len <= cobs_bytes.size() &&
                        ids::crypto::hex_to_bytes(hex_ptr, hex_len, cobs_bytes.data(), cobs_bytes.size())) {
                        const size_t dec_in =
                            (cobs_bytes[byte_len - 1U] == 0x00U) ? (byte_len - 1U) : byte_len;
                        const size_t raw_len =
                            ids::wire::cobs_decode(cobs_bytes.data(), dec_in, raw_out.data(), raw_out.size());
                        if (raw_len > 0U) {
                            (void)g_engine.ingest_wire_frame(raw_out.data(), raw_len, now_us);
                        }
                    }
                }
                ascii_len = 0U;
                g_uart_rx.reset();
                continue;
            }
            if (ascii_len < ascii_line.size() - 1U && byte >= 0x20U && byte <= 0x7EU) {
                ascii_line[ascii_len++] = static_cast<char>(byte);
                ascii_line[ascii_len] = '\0';
            }

            const size_t raw_len = g_uart_rx.feed_byte(byte, raw_out.data(), raw_out.size());
            if (raw_len > 0U) {
                (void)g_engine.ingest_wire_frame(raw_out.data(), raw_len, now_us);
            }
        }

        g_engine.tick(now_us);

        const bool allow = g_engine.sto_allow_actuators();
        const auto cur_state = g_engine.state();
        bcm2837::GpioSto::write(kStoPin, allow);
        bcm2837::GpioSto::write(kAlertLedPin, cur_state == ids::IdsState::kSafeStop);

        if (cur_state != prev_state) {
            log_state("TRANSITION", cur_state, allow, g_engine.snapshot(now_us).total_alerts);
            prev_state = cur_state;
        }

        ids::DetectionEvent ev{};
        while (g_engine.pop_event(ev)) {
            bcm2837::Pl011Uart::puts("[ALERT] ");
            bcm2837::Pl011Uart::puts(ids::to_string(ev.attack_type));
            bcm2837::Pl011Uart::puts(" | ");
            bcm2837::Pl011Uart::puts(ev.detail.data());
            bcm2837::Pl011Uart::puts("\n");
        }

        ids::AuditRecord rec{};
        while (g_engine.audit_ledger().pop_pending(rec)) {
            std::array<char, 384> line{};
            if (rec.format_line(line.data(), line.size()) > 0U) {
                bcm2837::Pl011Uart::puts("AUDIT:");
                bcm2837::Pl011Uart::puts(line.data());
            }
        }
    }
}
