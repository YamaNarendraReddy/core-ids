# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy

cmake_minimum_required(VERSION 3.16)
project(rpi3_baremetal_ids LANGUAGES C CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(rpi3_ids.elf
    boot.S
    main.cpp
    ../../libs/ids_core_embedded/src/sha256_hmac.cpp
    ../../libs/ids_core_embedded/src/wire_protocol.cpp
    ../../libs/ids_core_embedded/src/detectors.cpp
    ../../libs/ids_core_embedded/src/can_guard.cpp
    ../../libs/ids_core_embedded/src/audit_ledger.cpp
    ../../libs/ids_core_embedded/src/ids_engine.cpp
)

target_include_directories(rpi3_ids.elf PRIVATE
    .
    ../../libs/ids_core_embedded/include
)

target_compile_definitions(rpi3_ids.elf PRIVATE
    IDS_AUDIT_RING_CAP=8
    IDS_ENABLE_LIDAR=0
)

target_compile_options(rpi3_ids.elf PRIVATE
    -fno-exceptions
    -fno-rtti
    -Wall
    -Wextra
    -Werror
    -O2
    -mcpu=cortex-a53
    -mstrict-align
)

target_link_options(rpi3_ids.elf PRIVATE
    -T${CMAKE_CURRENT_SOURCE_DIR}/linker.ld
    -nostartfiles
    -Wl,--gc-sections
)
if(CMAKE_CXX_COMPILER MATCHES "none-elf")
    target_link_options(rpi3_ids.elf PRIVATE --specs=nosys.specs)
endif()
