# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy

cmake_minimum_required(VERSION 3.16)

add_executable(ids_test_core test_core.cpp)
target_link_libraries(ids_test_core PRIVATE ids_core_embedded)
target_compile_options(ids_test_core PRIVATE -Wall -Wextra -Werror -Wpedantic)
add_test(NAME ids_test_core COMMAND ids_test_core)

add_executable(ids_test_crypto_wire test_crypto_wire.cpp)
target_link_libraries(ids_test_crypto_wire PRIVATE ids_core_embedded)
target_compile_options(ids_test_crypto_wire PRIVATE -Wall -Wextra -Werror -Wpedantic)
add_test(NAME ids_test_crypto_wire COMMAND ids_test_crypto_wire)

add_executable(ids_test_can_guard test_can_guard.cpp)
target_link_libraries(ids_test_can_guard PRIVATE ids_core_embedded)
target_compile_options(ids_test_can_guard PRIVATE -Wall -Wextra -Werror -Wpedantic)
add_test(NAME ids_test_can_guard COMMAND ids_test_can_guard)

add_executable(ids_benchmark benchmark_ids.cpp)
target_link_libraries(ids_benchmark PRIVATE ids_core_embedded)
target_compile_options(ids_benchmark PRIVATE -Wall -Wextra -Werror -Wpedantic -O2)

add_executable(ids_test_c_api test_c_api.c)
set_target_properties(ids_test_c_api PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF
)
target_link_libraries(ids_test_c_api PRIVATE ids_core_embedded)
target_compile_options(ids_test_c_api PRIVATE -Wall -Wextra -Werror -Wpedantic)
add_test(NAME ids_test_c_api COMMAND ids_test_c_api)

add_executable(gen_wire_vectors gen_wire_vectors.cpp)
target_link_libraries(gen_wire_vectors PRIVATE ids_core_embedded)
target_compile_options(gen_wire_vectors PRIVATE -Wall -Wextra -Werror -Wpedantic)
