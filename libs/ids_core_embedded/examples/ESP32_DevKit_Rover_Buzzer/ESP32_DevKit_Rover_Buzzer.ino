// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy
/*
 * Kore-IDS Arduino IDE Example: ESP32 DevKit Rover + Active DC Buzzer on Pin D2
 *
 * Wiring:
 *   - Active DC Buzzer (+) -> ESP32 Pin D2 (GPIO 2, also onboard blue LED)
 *   - Active DC Buzzer (-) -> GND
 *   - Motor Driver STO EN  -> ESP32 Pin D4 (GPIO 4)
 *
 * Usage:
 *   1. In Arduino IDE: Sketch -> Include Library -> Add .ZIP Library... (select libs/ids_core_embedded)
 *   2. Board: "ESP32 Dev Module"
 *   3. Open Serial Monitor @ 115200 baud and type: help
 */

#include <Arduino.h>
#include <kore-ids.h>

#include <cstdio>
#include <cstring>

namespace {

constexpr int kBuzzerPinD2 = 2;
constexpr int kMotorEnablePinD4 = 4;
constexpr uint64_t kControlPeriodUs = 20000ULL; // 50 Hz rover loop

kore_ids::Guard g_ids;
ids::IdsState g_prev_state = ids::IdsState::kInit;
bool g_prev_buzzer = false;

float g_target_vx = 0.0F;
float g_target_wz = 0.0F;
float g_safe_vx = 0.0F;
float g_safe_wz = 0.0F;
float g_odom_vx = 0.0F;
float g_odom_wz = 0.0F;
bool g_spoof_odom = false;
uint64_t g_buzzer_test_until_us = 0ULL;
uint32_t g_last_cycle_count = 0U;
uint64_t g_next_tick_us = 0ULL;

void sync_outputs(uint64_t now_us) {
  const bool sto_allow = g_ids.sto_allow();
  const bool buzzer_on = g_ids.intrusion_active() || (now_us < g_buzzer_test_until_us);

  digitalWrite(kMotorEnablePinD4, sto_allow ? HIGH : LOW);
  digitalWrite(kBuzzerPinD2, buzzer_on ? HIGH : LOW);

  const ids::IdsState st = g_ids.state();
  if (st != g_prev_state || buzzer_on != g_prev_buzzer) {
    Serial.printf("STATE: %s -> %s | STO=%u | BUZZER_D2=%u | ATTACK=%s\r\n",
                  ids::to_string(g_prev_state),
                  ids::to_string(st),
                  sto_allow ? 1U : 0U,
                  buzzer_on ? 1U : 0U,
                  g_ids.last_attack_name());
    g_prev_state = st;
    g_prev_buzzer = buzzer_on;
  }

  char audit_line[384]{};
  while (g_ids.pop_audit_line(audit_line, sizeof(audit_line))) {
    Serial.print("AUDIT: ");
    Serial.println(audit_line);
  }
}

void print_status(uint64_t now_us) {
  const ids::EngineSnapshot snap = g_ids.snapshot(now_us);
  Serial.printf(
      "STATUS: state=%s sto=%u buzzer_D2=%u attack=%s cmd=(%.2f,%.2f) gated=(%.2f,%.2f) "
      "alerts=%llu sizeof(Guard)=%uB free_heap=%luB last_cycles=%lu\r\n",
      ids::to_string(snap.state),
      snap.sto_allow_actuators ? 1U : 0U,
      g_prev_buzzer ? 1U : 0U,
      g_ids.last_attack_name(),
      static_cast<double>(g_target_vx),
      static_cast<double>(g_target_wz),
      static_cast<double>(g_safe_vx),
      static_cast<double>(g_safe_wz),
      static_cast<unsigned long long>(snap.total_alerts),
      static_cast<unsigned int>(sizeof(kore_ids::Guard)),
      static_cast<unsigned long>(ESP.getFreeHeap()),
      static_cast<unsigned long>(g_last_cycle_count));
}

void handle_line(const char* line, uint64_t now_us) {
  if (std::strcmp(line, "help") == 0) {
    Serial.println("Commands: status | drive <vx> <wz> | attack rogue | attack flood | attack spoof | attack can | buzzer test | rearm");
  } else if (std::strcmp(line, "status") == 0) {
    print_status(now_us);
  } else if (std::strcmp(line, "buzzer test") == 0) {
    g_buzzer_test_until_us = now_us + 350000ULL;
    sync_outputs(now_us);
  } else if (std::strcmp(line, "rearm") == 0) {
    g_target_vx = 0.0F;
    g_target_wz = 0.0F;
    g_odom_vx = 0.0F;
    g_odom_wz = 0.0F;
    g_spoof_odom = false;
    Serial.println(g_ids.rearm(now_us, true) ? "REARM: SUCCESS" : "REARM: DENIED");
    sync_outputs(now_us);
  } else if (std::strncmp(line, "drive ", 6) == 0) {
    float vx = 0.0F;
    float wz = 0.0F;
    if (std::sscanf(line + 6, "%f %f", &vx, &wz) >= 1) {
      g_spoof_odom = false;
      g_target_vx = vx;
      g_target_wz = wz;
      g_ids.feed_drive(vx, wz, now_us);
      const auto gated = g_ids.filter_drive(vx, wz, now_us);
      g_safe_vx = gated.linear_x;
      g_safe_wz = gated.angular_z;
      sync_outputs(now_us);
    }
  } else if (std::strcmp(line, "attack rogue") == 0) {
    g_target_vx = 3.5F;
    g_ids.feed_drive(3.5F, 0.0F, now_us);
    sync_outputs(now_us);
  } else if (std::strcmp(line, "attack flood") == 0) {
    uint64_t t = now_us;
    for (int i = 0; i < 150; ++i) {
      t += 1000ULL;
      g_ids.feed_drive(0.35F, 0.0F, t);
    }
    sync_outputs(t);
  } else if (std::strcmp(line, "attack spoof") == 0) {
    g_target_vx = 0.85F;
    g_spoof_odom = true;
    uint64_t t = now_us;
    for (int i = 0; i < 20; ++i) {
      t += 20000ULL;
      g_ids.feed_drive(g_target_vx, 0.0F, t);
      g_ids.feed_odom(0.0F, 0.0F, t);
      g_ids.feed_imu(0.0F, 0.0F, 0.0F, t);
      g_ids.step(t);
    }
    sync_outputs(t);
  } else if (std::strcmp(line, "attack can") == 0) {
    const uint8_t payload[8] = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04};
    g_ids.feed_can(0x7FFU, payload, 8U, now_us);
    sync_outputs(now_us);
  }
}

void poll_serial(uint64_t now_us) {
  static char buf[96]{};
  static size_t len = 0U;

  while (Serial.available() > 0) {
    const int raw = Serial.read();
    if (raw < 0) {
      break;
    }
    const char ch = static_cast<char>(raw);
    if (ch == '\r' || ch == '\n') {
      if (len > 0U) {
        buf[len] = '\0';
        handle_line(buf, now_us);
        len = 0U;
      }
    } else if (len + 1U < sizeof(buf)) {
      buf[len++] = ch;
    }
  }
}

} // namespace

void setup() {
  pinMode(kBuzzerPinD2, OUTPUT);
  pinMode(kMotorEnablePinD4, OUTPUT);
  digitalWrite(kBuzzerPinD2, LOW);
  digitalWrite(kMotorEnablePinD4, LOW);

  Serial.begin(115200);
  ids::IdsConfig cfg{};
  cfg.platform = ids::PlatformKind::kGroundAgv;
  cfg.max_linear_vel_mps = 1.0F;
  cfg.max_angular_vel_rps = 2.5F;
  cfg.dos_rate_hz = 100U;
  cfg.require_heartbeat = false;
  cfg.auto_mitigate = true;

  const uint64_t now_us = static_cast<uint64_t>(micros());
  g_ids.begin(now_us, cfg, 1U, 0x0010U, true);
  sync_outputs(now_us);

  Serial.printf("ESP32 ARDUINO ROVER+IDS READY | sizeof(Guard)=%u B | FreeHeap=%lu B\r\n",
                static_cast<unsigned int>(sizeof(kore_ids::Guard)),
                static_cast<unsigned long>(ESP.getFreeHeap()));
  g_next_tick_us = now_us + kControlPeriodUs;
}

void loop() {
  const uint64_t now_us = static_cast<uint64_t>(micros());
  poll_serial(now_us);

  if (now_us >= g_next_tick_us) {
    const auto gated = g_ids.filter_drive(g_target_vx, g_target_wz, now_us);
    g_safe_vx = gated.linear_x;
    g_safe_wz = gated.angular_z;
    if (!g_spoof_odom) {
      g_odom_vx += (g_safe_vx - g_odom_vx) * 0.25F;
      g_odom_wz += (g_safe_wz - g_odom_wz) * 0.25F;
    }
    const uint32_t c0 = ESP.getCycleCount();
    g_ids.feed_drive(g_target_vx, g_target_wz, now_us);
    g_ids.feed_odom(g_spoof_odom ? 0.0F : g_odom_vx, g_odom_wz, now_us);
    g_ids.feed_imu(g_odom_wz, 0.0F, 0.0F, now_us);
    g_ids.step(now_us);
    g_last_cycle_count = ESP.getCycleCount() - c0;

    sync_outputs(now_us);
    g_next_tick_us = now_us + kControlPeriodUs;
  }
  delay(2);
}
