// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "transport_udp.hpp"

#include "sdkconfig.h"
#if CONFIG_IDS_ENABLE_WIFI_UDP
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"
#include "nvs_flash.h"

#include <arpa/inet.h>
#include <cstring>
#include <fcntl.h>
#endif

namespace ids_fw {

#if CONFIG_IDS_ENABLE_WIFI_UDP
namespace {
constexpr const char* kTag = "ids_udp";
volatile bool s_got_ip = false;

void wifi_event_handler(void* /*arg*/,
                        esp_event_base_t event_base,
                        int32_t event_id,
                        void* /*event_data*/) {
    if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
        s_got_ip = false;
        esp_wifi_connect();
    } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        s_got_ip = true;
        ESP_LOGI(kTag, "WiFi STA acquired IP");
    }
}
} // namespace
#endif

bool UdpTransport::init() noexcept {
#if CONFIG_IDS_ENABLE_WIFI_UDP
    if (CONFIG_IDS_WIFI_SSID[0] == '\0') {
        ESP_LOGW(kTag, "CONFIG_IDS_WIFI_SSID is empty — refusing unconfigured WiFi startup");
        return false;
    }
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t init_cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init_cfg));
    ESP_ERROR_CHECK(
        esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, nullptr));
    ESP_ERROR_CHECK(
        esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_handler, nullptr));

    wifi_config_t wifi_cfg{};
    std::strncpy(reinterpret_cast<char*>(wifi_cfg.sta.ssid),
                 CONFIG_IDS_WIFI_SSID,
                 sizeof(wifi_cfg.sta.ssid) - 1U);
    std::strncpy(reinterpret_cast<char*>(wifi_cfg.sta.password),
                 CONFIG_IDS_WIFI_PASSWORD,
                 sizeof(wifi_cfg.sta.password) - 1U);

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_cfg));
    ESP_ERROR_CHECK(esp_wifi_start());

    sock_fd_ = lwip_socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    if (sock_fd_ < 0) {
        ESP_LOGE(kTag, "Failed to allocate UDP socket");
        return false;
    }

    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons(static_cast<uint16_t>(CONFIG_IDS_UDP_RX_PORT));
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (lwip_bind(sock_fd_, reinterpret_cast<sockaddr*>(&bind_addr), sizeof(bind_addr)) < 0) {
        ESP_LOGE(kTag, "UDP bind failed on port %d", CONFIG_IDS_UDP_RX_PORT);
        lwip_close(sock_fd_);
        sock_fd_ = -1;
        return false;
    }
    const int flags = lwip_fcntl(sock_fd_, F_GETFL, 0);
    lwip_fcntl(sock_fd_, F_SETFL, flags | O_NONBLOCK);
    ready_ = true;
    ESP_LOGI(kTag, "WiFi UDP WireFrame socket listening on :%d", CONFIG_IDS_UDP_RX_PORT);
    return true;
#else
    return false;
#endif
}

void UdpTransport::poll(ids::IdsEngine& engine, uint64_t now_us) noexcept {
#if CONFIG_IDS_ENABLE_WIFI_UDP
    if (!ready_ || sock_fd_ < 0) {
        return;
    }
    std::array<uint8_t, ids::wire::kMaxWireFrameBytes> rx_buf{};
    sockaddr_in src_addr{};
    socklen_t addr_len = sizeof(src_addr);
    const int n = lwip_recvfrom(sock_fd_,
                                rx_buf.data(),
                                rx_buf.size(),
                                0,
                                reinterpret_cast<sockaddr*>(&src_addr),
                                &addr_len);
    if (n > 0) {
        (void)engine.ingest_wire_frame(rx_buf.data(), static_cast<size_t>(n), now_us);
    }
#else
    (void)engine;
    (void)now_us;
#endif
}

void UdpTransport::send_wire_frame(const ids::wire::WireFrame& frame,
                                   const ids::crypto::PreparedHmacKey& prepared_key) noexcept {
#if CONFIG_IDS_ENABLE_WIFI_UDP
    if (!ready_ || sock_fd_ < 0 || !s_got_ip) {
        return;
    }
    std::array<uint8_t, ids::wire::kMaxWireFrameBytes> raw{};
    const size_t raw_len = ids::wire::encode_frame(frame, prepared_key, raw.data(), raw.size());
    if (raw_len == 0U) {
        return;
    }
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(static_cast<uint16_t>(CONFIG_IDS_UDP_TX_PORT));
    dst.sin_addr.s_addr = inet_addr(CONFIG_IDS_UDP_TX_IP);
    (void)lwip_sendto(
        sock_fd_, raw.data(), raw_len, 0, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
#else
    (void)frame;
    (void)prepared_key;
#endif
}

} // namespace ids_fw
