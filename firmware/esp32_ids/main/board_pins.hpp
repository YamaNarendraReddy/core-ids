// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef ESP32_IDS_BOARD_PINS_HPP
#define ESP32_IDS_BOARD_PINS_HPP

#include "driver/gpio.h"
#include "sdkconfig.h"

namespace ids_fw {

class SafeTorqueInterlock {
public:
    SafeTorqueInterlock(const SafeTorqueInterlock&) = delete;
    SafeTorqueInterlock& operator=(const SafeTorqueInterlock&) = delete;

    SafeTorqueInterlock() noexcept = default;

    ~SafeTorqueInterlock() noexcept { force_safe_off(); }

    void init() noexcept {
        gpio_config_t sto_cfg{};
        sto_cfg.pin_bit_mask = (1ULL << static_cast<uint32_t>(CONFIG_IDS_STO_GPIO));
        sto_cfg.mode = GPIO_MODE_INPUT_OUTPUT; // Enables physical pin electrical readback diagnostic
        sto_cfg.pull_up_en = GPIO_PULLUP_DISABLE;
        sto_cfg.pull_down_en = GPIO_PULLDOWN_ENABLE;
        sto_cfg.intr_type = GPIO_INTR_DISABLE;
        gpio_config(&sto_cfg);

        if (CONFIG_IDS_LED_GPIO != CONFIG_IDS_STO_GPIO) {
            gpio_config_t led_cfg{};
            led_cfg.pin_bit_mask = (1ULL << static_cast<uint32_t>(CONFIG_IDS_LED_GPIO));
            led_cfg.mode = GPIO_MODE_OUTPUT;
            led_cfg.pull_up_en = GPIO_PULLUP_DISABLE;
            led_cfg.pull_down_en = GPIO_PULLDOWN_DISABLE;
            led_cfg.intr_type = GPIO_INTR_DISABLE;
            gpio_config(&led_cfg);
        }
        force_safe_off();
    }

    void set_actuator_enable(bool allow, bool alert_active) noexcept {
        allowed_ = allow;
        // Active-HIGH enable: 0V = Safe Torque Off (fail-closed)
        gpio_set_level(static_cast<gpio_num_t>(CONFIG_IDS_STO_GPIO), allow ? 1 : 0);
        if (CONFIG_IDS_LED_GPIO != CONFIG_IDS_STO_GPIO) {
            gpio_set_level(static_cast<gpio_num_t>(CONFIG_IDS_LED_GPIO), alert_active ? 1 : 0);
        }
    }

    void force_safe_off() noexcept {
        allowed_ = false;
        gpio_set_level(static_cast<gpio_num_t>(CONFIG_IDS_STO_GPIO), 0);
    }

    [[nodiscard]] bool is_allowed() const noexcept { return allowed_; }
    [[nodiscard]] int read_physical_sto_level() const noexcept {
        return gpio_get_level(static_cast<gpio_num_t>(CONFIG_IDS_STO_GPIO));
    }

private:
    bool allowed_{false};
};

} // namespace ids_fw

#endif // ESP32_IDS_BOARD_PINS_HPP
