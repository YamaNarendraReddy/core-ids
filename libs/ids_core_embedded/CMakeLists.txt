# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy

if(DEFINED ESP_PLATFORM)
    idf_component_register(
        SRCS
            "src/sha256_hmac.cpp"
            "src/wire_protocol.cpp"
            "src/detectors.cpp"
            "src/can_guard.cpp"
            "src/audit_ledger.cpp"
            "src/ids_engine.cpp"
            "src/core_ids_c_api.cpp"
        INCLUDE_DIRS
            "include"
    )
    target_compile_definitions(${COMPONENT_LIB} PUBLIC
        IDS_AUDIT_RING_CAP=8
        IDS_ENABLE_LIDAR=0
    )
    target_compile_options(${COMPONENT_LIB} PRIVATE
        -std=gnu++20
        -Wall
        -Wextra
        -Werror
        -Wno-missing-field-initializers
        -fno-exceptions
        -fno-rtti
    )
    return()
endif()

cmake_minimum_required(VERSION 3.16)
project(ids_core_embedded VERSION 1.0.0 LANGUAGES C CXX)

option(IDS_EMBEDDED_BUILD_TESTS "Build standalone GoogleTest unit tests and benchmarks" ON)
option(IDS_EMBEDDED_ENABLE_SANITIZERS "Enable ASan and UBSan for host test builds" OFF)
option(IDS_EMBEDDED_NO_EXCEPTIONS "Compile core library with -fno-exceptions -fno-rtti" ON)

add_library(ids_core_embedded STATIC
    src/sha256_hmac.cpp
    src/wire_protocol.cpp
    src/detectors.cpp
    src/can_guard.cpp
    src/audit_ledger.cpp
    src/ids_engine.cpp
    src/core_ids_c_api.cpp
)

add_library(ids::core_embedded ALIAS ids_core_embedded)

target_compile_features(ids_core_embedded PUBLIC cxx_std_20)
set_target_properties(ids_core_embedded PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON
)

target_include_directories(ids_core_embedded PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

target_compile_options(ids_core_embedded PRIVATE
    -Wall
    -Wextra
    -Werror
    -Wpedantic
    -Wconversion
    -Wshadow
    -Wdouble-promotion
)

if(IDS_EMBEDDED_NO_EXCEPTIONS)
    target_compile_options(ids_core_embedded PRIVATE -fno-exceptions -fno-rtti)
endif()

if(IDS_EMBEDDED_ENABLE_SANITIZERS)
    target_compile_options(ids_core_embedded PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(ids_core_embedded PUBLIC -fsanitize=address,undefined)
endif()

if(IDS_EMBEDDED_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
