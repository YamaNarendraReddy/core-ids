// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef ROVER_BUZZER_D2_HPP
#define ROVER_BUZZER_D2_HPP

#include "driver/gpio.h"
#include "sdkconfig.h"

#include <cstdint>

namespace rover_hw {

// Fail-closed hardware outputs: DC buzzer on D2 (GPIO 2) + Motor STO Enable on D4 (GPIO 4).
class SafetyOutputs {
public:
    bool init() noexcept {
        gpio_config_t out_cfg{};
        out_cfg.pin_bit_mask = (1ULL << CONFIG_ROVER_BUZZER_GPIO) |
                               (1ULL << CONFIG_ROVER_MOTOR_ENABLE_GPIO);
        out_cfg.mode = GPIO_MODE_OUTPUT;
        out_cfg.pull_up_en = GPIO_PULLUP_DISABLE;
        out_cfg.pull_down_en = GPIO_PULLDOWN_DISABLE;
        out_cfg.intr_type = GPIO_INTR_DISABLE;
        if (gpio_config(&out_cfg) != ESP_OK) {
            return false;
        }
        apply(false, false);
        return true;
    }

    void apply(bool motor_enable, bool buzzer_active) noexcept {
        if (motor_enable != motor_en_state_) {
            motor_en_state_ = motor_enable;
        }
        if (buzzer_active != buzzer_state_) {
            buzzer_state_ = buzzer_active;
        }
        gpio_set_level(static_cast<gpio_num_t>(CONFIG_ROVER_MOTOR_ENABLE_GPIO),
                       motor_enable ? 1 : 0);
        gpio_set_level(static_cast<gpio_num_t>(CONFIG_ROVER_BUZZER_GPIO),
                       buzzer_active ? 1 : 0);
    }

    [[nodiscard]] bool motor_enabled() const noexcept { return motor_en_state_; }
    [[nodiscard]] bool buzzer_active() const noexcept { return buzzer_state_; }

private:
    bool motor_en_state_{false};
    bool buzzer_state_{false};
};

} // namespace rover_hw

#endif // ROVER_BUZZER_D2_HPP
