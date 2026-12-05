#include "board_pins.hpp"
#include "ids_embedded/ids_engine.hpp"
#include "ids_embedded/wire_protocol.hpp"
#include "transport_can.hpp"
#include "transport_uart.hpp"
#include "transport_udp.hpp"

#include "esp_log.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"

#include <array>
#include <cstdio>

namespace {

constexpr const char* kTag = "ids_esp32";
constexpr uint16_t kNodeId = 0x0010U;
constexpr size_t kTaskStackBytes = 12288U;

StaticTask_t s_ids_tcb;
StackType_t s_ids_stack[kTaskStackBytes];

// Static instances => zero dynamic heap allocation for IDS engine or transports.
ids::IdsEngine s_engine;
ids_fw::SafeTorqueInterlock s_sto;
ids_fw::UartTransport s_uart;
ids_fw::CanTransport s_can;
ids_fw::UdpTransport s_udp;

void ids_realtime_task(void* /*arg*/) {
    (void)esp_task_wdt_add(nullptr);

    ids::IdsConfig cfg{};
#if CONFIG_IDS_PLATFORM_UAV
    cfg.platform = ids::PlatformKind::kUav;
#else
    cfg.platform = ids::PlatformKind::kGroundAgv;
#endif
    cfg.require_heartbeat = CONFIG_IDS_REQUIRE_HEARTBEAT;
    cfg.heartbeat_timeout_us = static_cast<uint64_t>(CONFIG_IDS_HEARTBEAT_TIMEOUT_MS) * 1000ULL;

    s_engine.configure(cfg);
    const uint64_t boot_us = static_cast<uint64_t>(esp_timer_get_time());
    s_engine.reset(1U);

    // Default industrial robot CAN allowlist active for both TWAI hardware and encapsulated WireFrames
    (void)s_engine.can_guard().add_rule(ids::CanRule{0x101U, 8U, false, 5000U, 0U});
    (void)s_engine.can_guard().add_rule(ids::CanRule{0x201U, 8U, false, 5000U, 0U});
    (void)s_engine.can_guard().add_rule(ids::CanRule{0x301U, 8U, false, 2000U, 0U});
    (void)s_engine.can_guard().add_rule(ids::CanRule{0x180U, 8U, false, 0U, 0U});

    // Wait for explicit authenticated ARM frame OR start armed in simulation/monitor mode
    ESP_LOGI(kTag,
             "ESP32 IDS Ready | target=%s | STO_GPIO=%d (INIT=SAFE_OFF, PIN_FB=%d) | HB=%s (%d ms)",
             ids::to_string(cfg.platform),
             CONFIG_IDS_STO_GPIO,
             s_sto.read_physical_sto_level(),
             cfg.require_heartbeat ? "REQUIRED" : "OPTIONAL",
             CONFIG_IDS_HEARTBEAT_TIMEOUT_MS);

    uint32_t tx_seq = 1U;
    uint64_t last_status_us = boot_us;
    ids::IdsState prev_state = s_engine.state();

    while (true) {
        const uint64_t now_us = static_cast<uint64_t>(esp_timer_get_time());

        s_uart.poll(s_engine, now_us);
        s_can.poll(s_engine, now_us);
        s_udp.poll(s_engine, now_us);

        s_engine.tick(now_us);

        const bool allow = s_engine.sto_allow_actuators();
        const ids::IdsState cur_state = s_engine.state();
        const bool alert_led =
            (cur_state == ids::IdsState::kSafeStop || cur_state == ids::IdsState::kFaultLock);
        s_sto.set_actuator_enable(allow, alert_led);

        if (cur_state != prev_state) {
            ESP_LOGW(kTag,
                     "STATE_TRANSITION %s -> %s | STO=%d | PIN_FB=%d",
                     ids::to_string(prev_state),
                     ids::to_string(cur_state),
                     allow ? 1 : 0,
                     s_sto.read_physical_sto_level());
            prev_state = cur_state;
        }

        // Flush any pending events to UART/CAN/UDP + HMAC audit stream
        ids::DetectionEvent ev{};
        while (s_engine.pop_event(ev)) {
            ESP_LOGE(kTag,
                     "[ALERT T%u] %s | src=%s | metric=%.2f | thresh=%.2f | %s",
                     static_cast<unsigned int>(ev.tier),
                     ids::to_string(ev.attack_type),
                     ev.source.data(),
                     static_cast<double>(ev.metric_value),
                     static_cast<double>(ev.threshold),
                     ev.detail.data());

            ids::wire::WireFrame wf{};
            wf.msg_type = ids::wire::WireMsgType::kAlert;
            wf.node_id = kNodeId;
            wf.seq_num = tx_seq++;
            wf.timestamp_us = now_us;
            wf.payload_len = ids::wire::pack_alert(ev, wf.payload.data(), wf.payload.size());
            s_uart.send_wire_frame(wf, s_engine.config().hmac_key);
            s_udp.send_wire_frame(wf, s_engine.config().hmac_key);
            s_can.publish_alert(ev);
        }

        ids::AuditRecord rec{};
        while (s_engine.audit_ledger().pop_pending(rec)) {
            static std::array<char, 384> s_audit_line{};
            if (rec.format_line(s_audit_line.data(), s_audit_line.size()) > 0U) {
                std::printf("AUDIT:%s", s_audit_line.data());
            }
        }

        // Periodic signed 1Hz telemetry heartbeat/status frame
        if ((now_us - last_status_us) >= 1000000ULL) {
            last_status_us = now_us;
            const auto snap = s_engine.snapshot(now_us);
            ESP_LOGI(kTag,
                     "STATUS state=%s sto=%d pin_fb=%d cmd_hz=%u can_hz=%u alerts=%llu rejected=%llu",
                     ids::to_string(snap.state),
                     snap.sto_allow_actuators ? 1 : 0,
                     s_sto.read_physical_sto_level(),
                     static_cast<unsigned int>(snap.cmd_rate_hz),
                     static_cast<unsigned int>(snap.can_rate_hz),
                     static_cast<unsigned long long>(snap.total_alerts),
                     static_cast<unsigned long long>(snap.total_wire_rejected));

            ids::wire::WireFrame st_frame{};
            st_frame.msg_type = ids::wire::WireMsgType::kStatusReport;
            st_frame.node_id = kNodeId;
            st_frame.seq_num = tx_seq++;
            st_frame.timestamp_us = now_us;
            st_frame.payload_len =
                ids::wire::pack_status(snap, st_frame.payload.data(), st_frame.payload.size());
            s_uart.send_wire_frame(st_frame, s_engine.config().hmac_key);
            s_udp.send_wire_frame(st_frame, s_engine.config().hmac_key);
        }

        (void)esp_task_wdt_reset();
        vTaskDelay(pdMS_TO_TICKS(10)); // Deterministic 100 Hz control/monitor cycle
    }
}

} // namespace

extern "C" void app_main(void) {
    s_sto.init(); // Fail-closed LOW before starting transports or tasks
    (void)s_uart.init();
    (void)s_can.init(s_engine);
    (void)s_udp.init();

    TaskHandle_t handle = xTaskCreateStatic(
        ids_realtime_task, "ids_rt", kTaskStackBytes, nullptr, 5, s_ids_stack, &s_ids_tcb);
    if (handle == nullptr) {
        s_sto.force_safe_off();
        ESP_LOGE(kTag, "Static RT task creation failed — STO locked OFF");
    }
}
