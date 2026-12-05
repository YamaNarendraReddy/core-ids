#include "transport_can.hpp"

#include "sdkconfig.h"
#if CONFIG_IDS_ENABLE_TWAI
#include "driver/twai.h"
#include "esp_log.h"
#endif

#include <cstring>

namespace ids_fw {

bool CanTransport::init(ids::IdsEngine& engine) noexcept {
#if CONFIG_IDS_ENABLE_TWAI
    twai_general_config_t g_config = TWAI_GENERAL_CONFIG_DEFAULT(
        static_cast<gpio_num_t>(CONFIG_IDS_TWAI_TX_GPIO),
        static_cast<gpio_num_t>(CONFIG_IDS_TWAI_RX_GPIO),
        TWAI_MODE_NORMAL);
    twai_timing_config_t t_config = TWAI_TIMING_CONFIG_500KBITS();
    twai_filter_config_t f_config = TWAI_FILTER_CONFIG_ACCEPT_ALL();

    if (twai_driver_install(&g_config, &t_config, &f_config) != ESP_OK) {
        ESP_LOGE("ids_twai", "TWAI install failed");
        return false;
    }
    if (twai_start() != ESP_OK) {
        ESP_LOGE("ids_twai", "TWAI start failed");
        return false;
    }

    // Default industrial robot CAN allowlist
    (void)engine.can_guard().add_rule(ids::CanRule{0x101U, 8U, false, 5000U, 0U});  // Motion cmd
    (void)engine.can_guard().add_rule(ids::CanRule{0x201U, 8U, false, 5000U, 0U});  // Wheel odom
    (void)engine.can_guard().add_rule(ids::CanRule{0x301U, 8U, false, 2000U, 0U});  // IMU

    ready_ = true;
    ESP_LOGI("ids_twai", "TWAI CAN IDS ready (500kbps, TX=%d RX=%d)",
             CONFIG_IDS_TWAI_TX_GPIO, CONFIG_IDS_TWAI_RX_GPIO);
    return true;
#else
    (void)engine;
    return false;
#endif
}

void CanTransport::poll(ids::IdsEngine& engine, uint64_t now_us) noexcept {
#if CONFIG_IDS_ENABLE_TWAI
    if (!ready_) {
        return;
    }
    twai_message_t msg{};
    while (twai_receive(&msg, 0) == ESP_OK) {
        ids::CanFrame cf{};
        cf.timestamp_us = now_us;
        cf.can_id = msg.identifier;
        cf.dlc = msg.data_length_code <= 8U ? msg.data_length_code : 8U;
        cf.extended_id = (msg.extd != 0U);
        cf.rtr = (msg.rtr != 0U);
        std::memcpy(cf.data.data(), msg.data, cf.dlc);
        engine.on_can_frame(cf, now_us);
    }
#else
    (void)engine;
    (void)now_us;
#endif
}

void CanTransport::publish_alert(const ids::DetectionEvent& ev) noexcept {
#if CONFIG_IDS_ENABLE_TWAI
    if (!ready_) {
        return;
    }
    twai_message_t tx{};
    tx.identifier = 0x180U; // High-priority IDS alert frame
    tx.data_length_code = 8U;
    tx.data[0] = static_cast<uint8_t>(ev.attack_type);
    tx.data[1] = static_cast<uint8_t>(ev.tier);
    tx.data[2] = static_cast<uint8_t>(ev.severity);
    tx.data[3] = static_cast<uint8_t>(ev.confidence * 100.0F);
    uint32_t metric_milli = static_cast<uint32_t>(ev.metric_value * 1000.0F);
    tx.data[4] = static_cast<uint8_t>(metric_milli & 0xFFU);
    tx.data[5] = static_cast<uint8_t>((metric_milli >> 8U) & 0xFFU);
    tx.data[6] = static_cast<uint8_t>((metric_milli >> 16U) & 0xFFU);
    tx.data[7] = static_cast<uint8_t>((metric_milli >> 24U) & 0xFFU);
    (void)twai_transmit(&tx, 0);
#else
    (void)ev;
#endif
}

} // namespace ids_fw
