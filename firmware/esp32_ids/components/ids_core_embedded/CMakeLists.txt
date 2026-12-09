# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy

idf_component_register(
    SRCS
        "../../../../libs/ids_core_embedded/src/sha256_hmac.cpp"
        "../../../../libs/ids_core_embedded/src/wire_protocol.cpp"
        "../../../../libs/ids_core_embedded/src/detectors.cpp"
        "../../../../libs/ids_core_embedded/src/can_guard.cpp"
        "../../../../libs/ids_core_embedded/src/audit_ledger.cpp"
        "../../../../libs/ids_core_embedded/src/ids_engine.cpp"
        "../../../../libs/ids_core_embedded/src/core_ids_c_api.cpp"
    INCLUDE_DIRS
        "../../../../libs/ids_core_embedded/include"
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
