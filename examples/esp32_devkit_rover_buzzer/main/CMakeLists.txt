# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy

idf_component_register(
    SRCS
        "app_main.cpp"
    INCLUDE_DIRS "."
    REQUIRES ids_core_embedded driver esp_timer freertos
)

target_compile_options(${COMPONENT_LIB} PRIVATE
    -std=gnu++20
    -Wall
    -Wextra
    -Werror
    -fno-exceptions
    -fno-rtti
)
