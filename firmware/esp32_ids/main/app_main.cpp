// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "board_pins.hpp"
#include "ids_embedded/can_guard.hpp"
#include "ids_embedded/ids_engine.hpp"
#include "ids_embedded/wire_protocol.hpp"
#include "transport_can.hpp"
#include "transport_uart.hpp"
#include "transport_udp.hpp"

#include "esp_cpu.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "sdkconfig.h"

#include <array>
#include <cstdio>

namespace {

constexpr const char* kTag = "ids_esp32";
constexpr uint16_t kNodeId = 0x0010U;
constexpr size_t kTaskStackWords = 6144U; // 24 KiB (StackType_t units, 4 bytes on ESP32)

StaticTask_t s_ids_tcb;
StackType_t s_ids_stack[kTaskStackWords];

// Static instances => zero dynamic heap allocation for IDS engine or transports.
ids::IdsEngine s_engine;
ids_fw::SafeTorqueInterlock s_sto;
ids_fw::UartTransport s_uart;
ids_fw::CanTransport s_can;
ids_fw::UdpTransport s_udp;

bool load_nvs_provisioning(ids::IdsConfig& cfg,
                           uint32_t& out_boot_epoch,
                           bool& out_provisioned_key,
                           uint64_t& out_audit_idx,
                           std::array<uint8_t, ids::kSha256DigestBytes>& out_audit_hmac) noexcept {
    out_boot_epoch = 1U;
    out_provisioned_key = false;
    out_audit_idx = 0ULL;
    out_audit_hmac.fill(0U);

    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        if (nvs_flash_erase() == ESP_OK) {
            ret = nvs_flash_init();
        }
    }
    if (ret != ESP_OK) {
        ESP_LOGW(kTag, "NVS unavailable (%d) — volatile epoch=1 fallback", static_cast<int>(ret));
        return false;
    }

    nvs_handle_t handle{};
    if (nvs_open("ids_cfg", NVS_READWRITE, &handle) != ESP_OK) {
        return false;
    }

    uint32_t prev_epoch = 0U;
    if (nvs_get_u32(handle, "boot_epoch", &prev_epoch) == ESP_OK) {
        out_boot_epoch = prev_epoch + 1U;
    }
    (void)nvs_set_u32(handle, "boot_epoch", out_boot_epoch);

    std::array<uint8_t, ids::kHmacKeyBytes> nvs_master_key{};
    size_t key_len = nvs_master_key.size();
    if (nvs_get_blob(handle, "master_key", nvs_master_key.data(), &key_len) == ESP_OK &&
        key_len == ids::kHmacKeyBytes) {
        cfg.apply_master_key(nvs_master_key);
        out_provisioned_key = true;
    }

#if CONFIG_IDS_NVS_PERSIST_AUDIT_TAIL
    uint64_t idx = 0ULL;
    size_t hmac_len = out_audit_hmac.size();
    if (nvs_get_u64(handle, "audit_idx", &idx) == ESP_OK && idx > 0ULL &&
        nvs_get_blob(handle, "audit_hmac", out_audit_hmac.data(), &hmac_len) == ESP_OK &&
        hmac_len == out_audit_hmac.size()) {
        out_audit_idx = idx;
    } else {
        out_audit_hmac.fill(0U);
    }
#else
    (void)out_audit_idx;
    (void)out_audit_hmac;
#endif

    (void)nvs_commit(handle);
    nvs_close(handle);
    return true;
}

#if CONFIG_IDS_NVS_PERSIST_AUDIT_TAIL
void save_nvs_audit_tail(uint64_t next_idx,
                         const std::array<uint8_t, ids::kSha256DigestBytes>& last_hmac) noexcept {
    nvs_handle_t handle{};
    if (nvs_open("ids_cfg", NVS_READWRITE, &handle) != ESP_OK) {
        return;
    }
    (void)nvs_set_u64(handle, "audit_idx", next_idx);
    (void)nvs_set_blob(handle, "audit_hmac", last_hmac.data(), last_hmac.size());
    (void)nvs_commit(handle);
    nvs_close(handle);
}
#endif

void esp32_audit_sink(const ids::AuditRecord& rec, void* /*ctx*/) noexcept {
    static std::array<char, 384> s_audit_line{};
    if (rec.format_line(s_audit_line.data(), s_audit_line.size()) > 0U) {
        std::printf("AUDIT:%s", s_audit_line.data());
    }
}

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

    uint32_t boot_epoch = 1U;
    bool provisioned_key = false;
    uint64_t saved_audit_idx = 0ULL;
    std::array<uint8_t, ids::kSha256DigestBytes> saved_audit_hmac{};
    (void)load_nvs_provisioning(cfg, boot_epoch, provisioned_key, saved_audit_idx, saved_audit_hmac);

    s_engine.set_local_node_id(kNodeId);
    s_engine.configure(cfg);
    const uint64_t boot_us = static_cast<uint64_t>(esp_timer_get_time());
    s_engine.reset(boot_epoch);
    if (saved_audit_idx > 0ULL) {
        s_engine.audit_ledger().seed_tail(saved_audit_idx, boot_epoch, saved_audit_hmac);
    }
    s_engine.audit_ledger().set_sink(&esp32_audit_sink, nullptr);
    ids::load_default_can_rules(s_engine.can_guard());

#if CONFIG_IDS_STRICT_NVS_KEY
    if (!provisioned_key) {
        s_engine.set_key_provisioned(false);
        s_engine.trigger_security_estop(boot_us,
                                        ids::AttackType::kWireAuthFailure,
                                        ids::DetectionTier::kTier3HardwareSafety,
                                        "nvs_keystore",
                                        "Strict NVS mode: master_key unprovisioned -> KEY LOCKED");
    } else {
        s_engine.set_key_provisioned(true);
    }
#else
    if (!provisioned_key) {
        ESP_LOGW(kTag, "Using default dev/HIL HMAC key (provision NVS 'ids_cfg/master_key' for prod)");
    }
#endif

    // Emit signed boot session sync frame so peers advance replay epoch cleanly
    {
        ids::wire::WireFrame sync{};
        sync.msg_type = ids::wire::WireMsgType::kSessionSync;
        sync.node_id = kNodeId;
        sync.seq_num = s_engine.next_tx_seq();
        sync.timestamp_us = boot_us;
        sync.payload_len = ids::wire::pack_session_sync(
            boot_epoch, s_engine.peek_tx_seq(), 0ULL, sync.payload.data(), sync.payload.size());
        s_uart.send_wire_frame(sync, s_engine.prepared_wire_key());
        s_udp.send_wire_frame(sync, s_engine.prepared_wire_key());
    }

    ESP_LOGI(kTag,
             "ESP32 IDS Ready | target=%s | engine=%zu B | epoch=%lu | key=%s | STO_GPIO=%d (INIT=SAFE_OFF, PIN_FB=%d) | HB=%s (%d ms)",
             ids::to_string(cfg.platform),
             sizeof(s_engine),
             static_cast<unsigned long>(boot_epoch),
             provisioned_key ? "NVS_HKDF" : "DEV_DEFAULT",
             CONFIG_IDS_STO_GPIO,
             s_sto.read_physical_sto_level(),
             cfg.require_heartbeat ? "REQUIRED" : "OPTIONAL",
             CONFIG_IDS_HEARTBEAT_TIMEOUT_MS);

    uint64_t last_status_us = boot_us;
    uint32_t max_cycle_cost = 0U;
    uint32_t last_cycle_cost = 0U;
    ids::IdsState prev_state = s_engine.state();

    while (true) {
        const uint32_t cyc_start = static_cast<uint32_t>(esp_cpu_get_cycle_count());
        const uint64_t now_us = static_cast<uint64_t>(esp_timer_get_time());

        // Check electrical readback of previous tick's commanded STO state (weld/short detection)
        s_engine.report_sto_feedback(s_sto.is_allowed(), s_sto.read_physical_sto_level() != 0, now_us);

        s_uart.poll(s_engine, now_us);
        s_can.poll(s_engine, now_us);
        s_udp.poll(s_engine, now_us);

        s_engine.tick(now_us);

        const bool allow = s_engine.sto_allow_actuators();
        const ids::IdsState cur_state = s_engine.state();
        const bool alert_led =
            (cur_state == ids::IdsState::kSafeStop || cur_state == ids::IdsState::kFaultLock);
        s_sto.set_actuator_enable(allow, alert_led);

        // Service any anti-replay challenge / challenge-ack frame queued by WireProtocol
        ids::wire::WireFrame ctrl_wf{};
        if (s_engine.pop_control_tx(ctrl_wf)) {
            s_uart.send_wire_frame(ctrl_wf, s_engine.prepared_wire_key());
            s_udp.send_wire_frame(ctrl_wf, s_engine.prepared_wire_key());
        }

        if (cur_state != prev_state) {
            ESP_LOGW(kTag,
                     "STATE_TRANSITION %s -> %s | STO=%d | PIN_FB=%d",
                     ids::to_string(prev_state),
                     ids::to_string(cur_state),
                     allow ? 1 : 0,
                     s_sto.read_physical_sto_level());
#if CONFIG_IDS_NVS_PERSIST_AUDIT_TAIL
            if (cur_state == ids::IdsState::kSafeStop || cur_state == ids::IdsState::kFaultLock) {
                save_nvs_audit_tail(s_engine.audit_ledger().next_index(),
                                    s_engine.audit_ledger().last_hmac());
            }
#endif
            prev_state = cur_state;
        }

        // Flush events & audit records bounded per tick so UART0 TX ring never blocks RT loop
        ids::DetectionEvent ev{};
        int flushed_events = 0;
        while (flushed_events < 3 && s_engine.pop_event(ev)) {
            ++flushed_events;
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
            wf.seq_num = s_engine.next_tx_seq();
            wf.timestamp_us = now_us;
            wf.payload_len = ids::wire::pack_alert(ev, wf.payload.data(), wf.payload.size());
            s_uart.send_wire_frame(wf, s_engine.prepared_wire_key());
            s_udp.send_wire_frame(wf, s_engine.prepared_wire_key());
            s_can.publish_alert(ev, now_us);
        }

        const uint32_t cyc_elapsed = static_cast<uint32_t>(esp_cpu_get_cycle_count()) - cyc_start;
        last_cycle_cost = cyc_elapsed;
        if (cyc_elapsed > max_cycle_cost) {
            max_cycle_cost = cyc_elapsed;
        }

        // Periodic signed 1Hz telemetry heartbeat/status frame
        if ((now_us - last_status_us) >= 1000000ULL) {
            last_status_us = now_us;
            const auto snap = s_engine.snapshot(now_us);
            const UBaseType_t stack_hwm = uxTaskGetStackHighWaterMark(nullptr);
            ESP_LOGI(kTag,
                     "STATUS state=%s sto=%d pin_fb=%d cmd_hz=%u can_hz=%u alerts=%llu rejected=%llu cyc=%lu/%lu stack_free=%lu heap_free=%lu min_heap=%lu",
                     ids::to_string(snap.state),
                     snap.sto_allow_actuators ? 1 : 0,
                     s_sto.read_physical_sto_level(),
                     static_cast<unsigned int>(snap.cmd_rate_hz),
                     static_cast<unsigned int>(snap.can_rate_hz),
                     static_cast<unsigned long long>(snap.total_alerts),
                     static_cast<unsigned long long>(snap.total_wire_rejected),
                     static_cast<unsigned long>(last_cycle_cost),
                     static_cast<unsigned long>(max_cycle_cost),
                     static_cast<unsigned long>(stack_hwm),
                     static_cast<unsigned long>(esp_get_free_heap_size()),
                     static_cast<unsigned long>(esp_get_minimum_free_heap_size()));

            ids::wire::WireFrame st_frame{};
            st_frame.msg_type = ids::wire::WireMsgType::kStatusReport;
            st_frame.node_id = kNodeId;
            st_frame.seq_num = s_engine.next_tx_seq();
            st_frame.timestamp_us = now_us;
            st_frame.payload_len =
                ids::wire::pack_status(snap, st_frame.payload.data(), st_frame.payload.size());
            s_uart.send_wire_frame(st_frame, s_engine.prepared_wire_key());
            s_udp.send_wire_frame(st_frame, s_engine.prepared_wire_key());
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
        ids_realtime_task, "ids_rt", kTaskStackWords, nullptr, 5, s_ids_stack, &s_ids_tcb);
    if (handle == nullptr) {
        s_sto.force_safe_off();
        ESP_LOGE(kTag, "Static RT task creation failed — STO locked OFF");
    }
}
