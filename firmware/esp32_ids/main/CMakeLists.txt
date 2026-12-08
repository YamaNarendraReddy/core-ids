# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy

idf_component_register(
    SRCS
        "app_main.cpp"
        "transport_uart.cpp"
        "transport_can.cpp"
        "transport_udp.cpp"
    INCLUDE_DIRS "."
    REQUIRES ids_core_embedded driver esp_timer esp_wifi esp_netif nvs_flash lwip esp_event
)

target_compile_options(${COMPONENT_LIB} PRIVATE
    -std=gnu++20
    -Wall
    -Wextra
    -Werror
    -fno-exceptions
    -fno-rtti
)
