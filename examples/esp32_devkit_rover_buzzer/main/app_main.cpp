// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "buzzer_d2.hpp"
#include "kore-ids.h"

#include "driver/uart.h"
#include "driver/uart_vfs.h"
#include "esp_cpu.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

constexpr const char* kTag = "rover_ids";
constexpr uint64_t kControlPeriodUs = 20000ULL; // 50 Hz rover motor control loop

kore_ids::Guard g_ids;
rover_hw::SafetyOutputs g_hw;

struct RoverPlant {
    float target_vx{0.0F};
    float target_wz{0.0F};
    float safe_vx{0.0F};
    float safe_wz{0.0F};
    float odom_vx{0.0F};
    float odom_wz{0.0F};
    bool spoof_odom{false};
    bool drift_odom{false};
    float drift_bias_mps{0.0F};
    uint64_t buzzer_test_until_us{0ULL};
};

struct PerfStats {
    uint32_t samples{0U};
    uint32_t min_cycles{UINT32_MAX};
    uint32_t max_cycles{0U};
    uint64_t total_cycles{0ULL};
    uint32_t last_cycles{0U};

    void record(uint32_t cycles) noexcept {
        last_cycles = cycles;
        ++samples;
        total_cycles += cycles;
        if (cycles < min_cycles) {
            min_cycles = cycles;
        }
        if (cycles > max_cycles) {
            max_cycles = cycles;
        }
    }
};

RoverPlant g_rover{};
PerfStats g_perf{};
ids::IdsState g_prev_state{ids::IdsState::kInit};
bool g_prev_buzzer{false};

void init_console_uart() noexcept {
    uart_config_t cfg{};
    cfg.baud_rate = CONFIG_ROVER_UART_BAUD;
    cfg.data_bits = UART_DATA_8_BITS;
    cfg.parity = UART_PARITY_DISABLE;
    cfg.stop_bits = UART_STOP_BITS_1;
    cfg.flow_ctrl = UART_HW_FLOWCTRL_DISABLE;
    cfg.source_clk = UART_SCLK_DEFAULT;

    (void)uart_param_config(UART_NUM_0, &cfg);
    (void)uart_driver_install(UART_NUM_0, 1024, 2048, 0, nullptr, 0);
    uart_vfs_dev_use_driver(UART_NUM_0);
}

void sync_hardware_outputs(uint64_t now_us) noexcept {
    const bool sto_allow = g_ids.sto_allow();
    const bool intrusion = g_ids.intrusion_active();
    const bool test_chirp = (now_us < g_rover.buzzer_test_until_us);
    const bool buzzer_on = intrusion || test_chirp;

    g_hw.apply(sto_allow, buzzer_on);

    const ids::IdsState st = g_ids.state();
    if (st != g_prev_state || buzzer_on != g_prev_buzzer) {
        std::printf("STATE: %s -> %s | STO=%u | MOTOR_D%d=%u | BUZZER_D%d=%u | ATTACK=%s\n",
                    ids::to_string(g_prev_state),
                    ids::to_string(st),
                    sto_allow ? 1U : 0U,
                    CONFIG_ROVER_MOTOR_ENABLE_GPIO,
                    sto_allow ? 1U : 0U,
                    CONFIG_ROVER_BUZZER_GPIO,
                    buzzer_on ? 1U : 0U,
                    g_ids.last_attack_name());
        g_prev_state = st;
        g_prev_buzzer = buzzer_on;
    }

    char audit_line[384]{};
    while (g_ids.pop_audit_line(audit_line, sizeof(audit_line))) {
        std::printf("AUDIT: %s\n", audit_line);
    }
}

void print_help() noexcept {
    std::printf(
        "\n--- Kore-IDS ESP32 DevKit Rover + D%d DC Buzzer Commands ---\n"
        "  status              Print IDS state, D%d buzzer, memory & cycle stats\n"
        "  drive <vx> <wz>     Set rover drive velocity (nominal <= 1.0 m/s)\n"
        "  attack rogue        Inject rogue velocity spike (3.5 m/s -> ROGUE_BOUNDS)\n"
        "  attack flood        Inject DoS command flood (150 frames -> DOS_RATE)\n"
        "  attack spoof        Spoof frozen wheel odometry while rover drives\n"
        "  attack drift        Inject gradual odometry drift (CUSUM_DRIFT)\n"
        "  attack can          Inject unauthorized CAN frame 0x7FF\n"
        "  buzzer test         Chirp D%d active DC buzzer for 350 ms\n"
        "  rearm               Clear intrusion lock and silence D%d buzzer\n"
        "  help                Show this command reference\n\n",
        CONFIG_ROVER_BUZZER_GPIO,
        CONFIG_ROVER_BUZZER_GPIO,
        CONFIG_ROVER_BUZZER_GPIO,
        CONFIG_ROVER_BUZZER_GPIO);
}

void print_status(uint64_t now_us) noexcept {
    const ids::EngineSnapshot snap = g_ids.snapshot(now_us);
    const uint32_t avg_cycles =
        (g_perf.samples > 0U) ? static_cast<uint32_t>(g_perf.total_cycles / g_perf.samples) : 0U;
    const uint32_t min_cycles = (g_perf.samples > 0U) ? g_perf.min_cycles : 0U;
    const UBaseType_t stack_hwm_words = uxTaskGetStackHighWaterMark(nullptr);

    std::printf(
        "STATUS: state=%s sto=%u motor_D%d=%u buzzer_D%d=%u attack=%s "
        "cmd=(%.2f,%.2f) safe=(%.2f,%.2f) odom=(%.2f,%.2f) alerts=%llu "
        "chi2=%.2f cusum=%.2f\n",
        ids::to_string(snap.state),
        snap.sto_allow_actuators ? 1U : 0U,
        CONFIG_ROVER_MOTOR_ENABLE_GPIO,
        g_hw.motor_enabled() ? 1U : 0U,
        CONFIG_ROVER_BUZZER_GPIO,
        g_hw.buzzer_active() ? 1U : 0U,
        g_ids.last_attack_name(),
        static_cast<double>(g_rover.target_vx),
        static_cast<double>(g_rover.target_wz),
        static_cast<double>(g_rover.safe_vx),
        static_cast<double>(g_rover.safe_wz),
        static_cast<double>(g_rover.odom_vx),
        static_cast<double>(g_rover.odom_wz),
        static_cast<unsigned long long>(snap.total_alerts),
        static_cast<double>(snap.last_chi2_score),
        static_cast<double>(snap.last_cusum_score));
    std::printf(
        "MEM_PERF: sizeof(IdsEngine)=%u B | sizeof(Guard)=%u B | free_heap=%lu B | "
        "min_heap=%lu B | stack_hwm=%lu B | tick_cycles(last/avg/min/max)=%lu/%lu/%lu/%lu "
        "(avg=%.2f us @ %dMHz)\n",
        static_cast<unsigned int>(sizeof(ids::IdsEngine)),
        static_cast<unsigned int>(sizeof(kore_ids::Guard)),
        static_cast<unsigned long>(esp_get_free_heap_size()),
        static_cast<unsigned long>(esp_get_minimum_free_heap_size()),
        static_cast<unsigned long>(stack_hwm_words * sizeof(StackType_t)),
        static_cast<unsigned long>(g_perf.last_cycles),
        static_cast<unsigned long>(avg_cycles),
        static_cast<unsigned long>(min_cycles),
        static_cast<unsigned long>(g_perf.max_cycles),
        static_cast<double>(avg_cycles) / static_cast<double>(CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ),
        CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ);
}

void handle_cli_line(const char* line, uint64_t now_us) noexcept {
    while (*line == ' ' || *line == '\t') {
        ++line;
    }
    if (*line == '\0') {
        return;
    }

    if (std::strcmp(line, "help") == 0) {
        print_help();
        return;
    }
    if (std::strcmp(line, "status") == 0) {
        print_status(now_us);
        return;
    }
    if (std::strcmp(line, "buzzer test") == 0) {
        g_rover.buzzer_test_until_us = now_us + 350000ULL;
        std::printf("BUZZER_TEST: pulsing D%d (GPIO %d) HIGH for 350 ms\n",
                    CONFIG_ROVER_BUZZER_GPIO,
                    CONFIG_ROVER_BUZZER_GPIO);
        sync_hardware_outputs(now_us);
        return;
    }
    if (std::strcmp(line, "rearm") == 0) {
        g_rover.target_vx = 0.0F;
        g_rover.target_wz = 0.0F;
        g_rover.odom_vx = 0.0F;
        g_rover.odom_wz = 0.0F;
        g_rover.spoof_odom = false;
        g_rover.drift_odom = false;
        g_rover.drift_bias_mps = 0.0F;
        const bool ok = g_ids.rearm(now_us, true);
        std::printf("REARM: %s | state=%s | buzzer_D%d=%u\n",
                    ok ? "SUCCESS" : "DENIED (wait cooldown)",
                    g_ids.state_name(),
                    CONFIG_ROVER_BUZZER_GPIO,
                    g_ids.intrusion_active() ? 1U : 0U);
        sync_hardware_outputs(now_us);
        return;
    }
    if (std::strncmp(line, "drive ", 6) == 0) {
        float vx = 0.0F;
        float wz = 0.0F;
        if (std::sscanf(line + 6, "%f %f", &vx, &wz) >= 1) {
            g_rover.spoof_odom = false;
            g_rover.drift_odom = false;
            g_rover.drift_bias_mps = 0.0F;
            g_rover.target_vx = vx;
            g_rover.target_wz = wz;
            g_ids.feed_drive(vx, wz, now_us);
            const auto gated = g_ids.filter_drive(vx, wz, now_us);
            g_rover.safe_vx = gated.linear_x;
            g_rover.safe_wz = gated.angular_z;
            std::printf("DRIVE: req=(%.2f,%.2f) -> gated=(%.2f,%.2f)\n",
                        static_cast<double>(vx),
                        static_cast<double>(wz),
                        static_cast<double>(g_rover.safe_vx),
                        static_cast<double>(g_rover.safe_wz));
            sync_hardware_outputs(now_us);
        } else {
            std::printf("Usage: drive <vx_mps> [wz_rps]\n");
        }
        return;
    }
    if (std::strcmp(line, "attack rogue") == 0) {
        g_rover.target_vx = 3.5F;
        g_rover.target_wz = 0.0F;
        g_ids.feed_drive(3.5F, 0.0F, now_us);
        sync_hardware_outputs(now_us);
        return;
    }
    if (std::strcmp(line, "attack flood") == 0) {
        uint64_t t = now_us;
        for (int i = 0; i < 150; ++i) {
            t += 1000ULL;
            g_ids.feed_drive(0.35F, 0.0F, t);
        }
        sync_hardware_outputs(t);
        return;
    }
    if (std::strcmp(line, "attack spoof") == 0) {
        g_rover.target_vx = 0.85F;
        g_rover.target_wz = 0.0F;
        g_rover.spoof_odom = true;
        g_rover.odom_vx = 0.0F;
        uint64_t t = now_us;
        for (int i = 0; i < 20; ++i) {
            t += 20000ULL;
            g_ids.feed_drive(g_rover.target_vx, 0.0F, t);
            g_ids.feed_odom(0.0F, 0.0F, t);
            g_ids.feed_imu(0.0F, 0.0F, 0.0F, t);
            g_ids.step(t);
        }
        sync_hardware_outputs(t);
        return;
    }
    if (std::strcmp(line, "attack drift") == 0) {
        g_rover.target_vx = 0.70F;
        g_rover.target_wz = 0.0F;
        g_rover.drift_odom = true;
        g_rover.drift_bias_mps = 0.40F;
        uint64_t t = now_us;
        for (int i = 0; i < 25; ++i) {
            t += 20000ULL;
            g_ids.feed_drive(g_rover.target_vx, 0.0F, t);
            g_ids.feed_odom(0.25F, 0.0F, t);
            g_ids.feed_imu(0.0F, 0.0F, 0.0F, t);
            g_ids.step(t);
        }
        sync_hardware_outputs(t);
        return;
    }
    if (std::strcmp(line, "attack can") == 0) {
        const uint8_t payload[8]{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04};
        g_ids.feed_can(0x7FFU, payload, 8U, now_us);
        sync_hardware_outputs(now_us);
        return;
    }

    std::printf("Unknown command '%s'. Type 'help'.\n", line);
}

void poll_uart_cli(uint64_t now_us) noexcept {
    static char line_buf[96]{};
    static size_t line_len = 0U;

    uint8_t ch = 0U;
    while (uart_read_bytes(UART_NUM_0, &ch, 1U, 0U) == 1) {
        if (ch == '\r' || ch == '\n') {
            if (line_len > 0U) {
                line_buf[line_len] = '\0';
                handle_cli_line(line_buf, now_us);
                line_len = 0U;
            }
        } else if (ch == '\b' || ch == 0x7FU) {
            if (line_len > 0U) {
                --line_len;
            }
        } else if (line_len + 1U < sizeof(line_buf)) {
            line_buf[line_len++] = static_cast<char>(ch);
        }
    }
}

void step_rover_loop(uint64_t now_us) noexcept {
    // Filtered actuation: drops immediately to (0, 0) whenever IDS trips SAFE_STOP/FAULT_LOCK
    const auto gated = g_ids.filter_drive(g_rover.target_vx, g_rover.target_wz, now_us);
    g_rover.safe_vx = gated.linear_x;
    g_rover.safe_wz = gated.angular_z;

    if (!g_rover.spoof_odom) {
        // First-order rover motor response matching tau = 0.18s (dt = 0.02s -> alpha = 0.25)
        g_rover.odom_vx += (g_rover.safe_vx - g_rover.odom_vx) * 0.25F;
        g_rover.odom_wz += (g_rover.safe_wz - g_rover.odom_wz) * 0.25F;
    }

    const float reported_vx =
        g_rover.spoof_odom ? 0.0F : (g_rover.odom_vx - g_rover.drift_bias_mps);

    const uint32_t c_start = esp_cpu_get_cycle_count();
    g_ids.feed_drive(g_rover.target_vx, g_rover.target_wz, now_us);
    g_ids.feed_odom(reported_vx, g_rover.odom_wz, now_us);
    g_ids.feed_imu(g_rover.odom_wz, 0.0F, 0.0F, now_us);
    g_ids.step(now_us);
    const uint32_t c_end = esp_cpu_get_cycle_count();
    g_perf.record(c_end - c_start);

    sync_hardware_outputs(now_us);
}

} // namespace

extern "C" void app_main(void) {
    init_console_uart();
    if (!g_hw.init()) {
        ESP_LOGE(kTag, "GPIO safety output init failed");
    }

    ids::IdsConfig cfg{};
    cfg.platform = ids::PlatformKind::kGroundAgv;
    cfg.max_linear_vel_mps = 1.0F;
    cfg.max_angular_vel_rps = 2.5F;
    cfg.dos_rate_hz = 100U;
    cfg.can_max_rate_hz = 500U;
    cfg.require_heartbeat = false;
    cfg.auto_mitigate = true;

    const uint64_t boot_us = static_cast<uint64_t>(esp_timer_get_time());
    g_ids.begin(boot_us, cfg, 1U, 0x0010U, true);
    sync_hardware_outputs(boot_us);

    std::printf("ESP32-DEVKIT ROVER+IDS READY | STATE=%s | STO=%u | MOTOR_D%d=%u | BUZZER_D%d=%u\n",
                g_ids.state_name(),
                g_ids.sto_allow() ? 1U : 0U,
                CONFIG_ROVER_MOTOR_ENABLE_GPIO,
                g_hw.motor_enabled() ? 1U : 0U,
                CONFIG_ROVER_BUZZER_GPIO,
                g_hw.buzzer_active() ? 1U : 0U);
    print_status(boot_us);
    print_help();

    uint64_t next_tick_us = boot_us + kControlPeriodUs;
    while (true) {
        const uint64_t now_us = static_cast<uint64_t>(esp_timer_get_time());
        poll_uart_cli(now_us);
        if (now_us >= next_tick_us) {
            step_rover_loop(now_us);
            next_tick_us = now_us + kControlPeriodUs;
        }
        vTaskDelay(pdMS_TO_TICKS(5));
    }
}
