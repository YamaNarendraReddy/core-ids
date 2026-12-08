// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "transport_uart.hpp"
#include "ids_embedded/sha256_hmac.hpp"

#include "driver/uart.h"
#include "driver/uart_vfs.h"
#include "esp_log.h"
#include "sdkconfig.h"

#include <cstdio>
#include <cstring>

namespace ids_fw {

namespace {
constexpr const char* kTag = "ids_uart";
} // namespace

bool UartTransport::init() noexcept {
    const uart_port_t port = static_cast<uart_port_t>(CONFIG_IDS_UART_PORT);
    uart_config_t cfg{};
    cfg.baud_rate = CONFIG_IDS_UART_BAUD;
    cfg.data_bits = UART_DATA_8_BITS;
    cfg.parity = UART_PARITY_DISABLE;
    cfg.stop_bits = UART_STOP_BITS_1;
    cfg.flow_ctrl = UART_HW_FLOWCTRL_DISABLE;
    cfg.source_clk = UART_SCLK_DEFAULT;

    if (uart_param_config(port, &cfg) != ESP_OK) {
        return false;
    }
    if (uart_driver_install(port, 1024, 8192, 0, nullptr, 0) != ESP_OK) {
        return false;
    }
    if (port == CONFIG_ESP_CONSOLE_UART_NUM) {
        // Route ESP_LOG / stdout through the same DMA/ISR UART TX ring buffer so WIRE: and AUDIT: never interleave.
        uart_vfs_dev_use_driver(static_cast<int>(port));
    }
    ready_ = true;
    ESP_LOGI(kTag, "UART%d WireFrame bridge active @ %d baud", CONFIG_IDS_UART_PORT, CONFIG_IDS_UART_BAUD);
    return true;
}

void UartTransport::handle_raw_packet(const uint8_t* raw,
                                      size_t len,
                                      ids::IdsEngine& engine,
                                      uint64_t now_us) noexcept {
    ids::wire::WireFrame decoded{};
    const auto st = engine.ingest_wire_frame(raw, len, now_us, &decoded);
    if (st != ids::wire::DecodeStatus::kOk) {
        ESP_LOGW(kTag, "Rejected wire frame (status=%u, len=%u)",
                 static_cast<unsigned int>(st),
                 static_cast<unsigned int>(len));
    }
}

void UartTransport::poll(ids::IdsEngine& engine, uint64_t now_us) noexcept {
    if (!ready_) {
        return;
    }
    const uart_port_t port = static_cast<uart_port_t>(CONFIG_IDS_UART_PORT);
    std::array<uint8_t, 128> rx_buf{};
    std::array<uint8_t, ids::wire::kMaxWireFrameBytes> raw_out{};

    for (int chunk = 0; chunk < 8; ++chunk) {
        const int n = uart_read_bytes(port, rx_buf.data(), rx_buf.size(), 0);
        if (n <= 0) {
            break;
        }
        for (int i = 0; i < n; ++i) {
            const uint8_t b = rx_buf[static_cast<size_t>(i)];

#if CONFIG_IDS_ALLOW_HEX_WIRE_CLI
            if (b == '\n' || b == '\r') {
                const bool is_hex_line =
                    (ascii_len_ > 4U) && (std::strncmp(ascii_line_.data(), "HEX:", 4U) == 0);
                ascii_line_[ascii_len_] = '\0';
                if (is_hex_line) {
                    const char* hex_ptr = ascii_line_.data() + 4U;
                    const size_t hex_len = ascii_len_ - 4U;
                    std::array<uint8_t, ids::wire::kMaxCobsFrameBytes> cobs_bytes{};
                    const size_t byte_len = hex_len / 2U;
                    if (byte_len > 0U && byte_len <= cobs_bytes.size() &&
                        ids::crypto::hex_to_bytes(hex_ptr, hex_len, cobs_bytes.data(), cobs_bytes.size())) {
                        // Strip trailing 0x00 delimiter if included in hex
                        const size_t decode_in_len =
                            (cobs_bytes[byte_len - 1U] == 0x00U) ? (byte_len - 1U) : byte_len;
                        const size_t raw_len =
                            ids::wire::cobs_decode(cobs_bytes.data(), decode_in_len, raw_out.data(), raw_out.size());
                        if (raw_len > 0U) {
                            handle_raw_packet(raw_out.data(), raw_len, engine, now_us);
                        }
                    }
                    ascii_len_ = 0U;
                    binary_decoder_.reset();
                    continue;
                }
                ascii_len_ = 0U;
            } else if (ascii_len_ < ascii_line_.size() - 1U && b >= 0x20U && b <= 0x7EU) {
                ascii_line_[ascii_len_++] = static_cast<char>(b);
                ascii_line_[ascii_len_] = '\0';
            } else {
                ascii_len_ = 0U;
            }
#endif

            const size_t raw_len = binary_decoder_.feed_byte(b, raw_out.data(), raw_out.size());
            if (raw_len > 0U) {
                handle_raw_packet(raw_out.data(), raw_len, engine, now_us);
            }
        }
    }
}

void UartTransport::send_wire_frame(const ids::wire::WireFrame& frame,
                                    const ids::crypto::PreparedHmacKey& prepared_key) noexcept {
    if (!ready_) {
        return;
    }
    std::array<uint8_t, ids::wire::kMaxWireFrameBytes> raw{};
    const size_t raw_len = ids::wire::encode_frame(frame, prepared_key, raw.data(), raw.size());
    if (raw_len == 0U) {
        return;
    }
    std::array<uint8_t, ids::wire::kMaxCobsFrameBytes> cobs{};
    const size_t cobs_len = ids::wire::cobs_encode(raw.data(), raw_len, cobs.data(), cobs.size());
    if (cobs_len == 0U || cobs_len >= cobs.size()) {
        return;
    }
    cobs[cobs_len] = 0x00U;

#if CONFIG_IDS_UART_PORT == 0 && CONFIG_IDS_ALLOW_HEX_WIRE_CLI
    // On console UART0, emit hex line so logs and binary wire packets stay cleanly separated
    std::array<char, (ids::wire::kMaxCobsFrameBytes * 2U) + 12U> hex_line{};
    std::memcpy(hex_line.data(), "WIRE:", 5U);
    ids::crypto::bytes_to_hex(cobs.data(), cobs_len + 1U, hex_line.data() + 5U, hex_line.size() - 7U);
    const size_t cur_len = std::strlen(hex_line.data());
    hex_line[cur_len] = '\n';
    uart_write_bytes(UART_NUM_0, hex_line.data(), cur_len + 1U);
#else
    const uart_port_t port = static_cast<uart_port_t>(CONFIG_IDS_UART_PORT);
    uart_write_bytes(port, reinterpret_cast<const char*>(cobs.data()), cobs_len + 1U);
#endif
}

} // namespace ids_fw
