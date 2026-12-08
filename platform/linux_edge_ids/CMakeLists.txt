# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy

cmake_minimum_required(VERSION 3.16)
project(linux_edge_ids VERSION 1.0.0 LANGUAGES CXX)

option(IDS_EDGE_BUILD_TESTS "Build Linux edge daemon unit tests" ON)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT TARGET ids_core_embedded)
    set(IDS_EMBEDDED_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    add_subdirectory(../../libs/ids_core_embedded "${CMAKE_CURRENT_BINARY_DIR}/ids_core_embedded_build" EXCLUDE_FROM_ALL)
endif()

add_library(ids_edge_lib STATIC
    src/linux_net_monitor.cpp
    src/persistent_audit.cpp
    src/transports.cpp
)

target_include_directories(ids_edge_lib PUBLIC
    include
    ../../libs/ids_core_embedded/include
)
target_link_libraries(ids_edge_lib PUBLIC ids_core_embedded pthread)
target_compile_options(ids_edge_lib PRIVATE
    -Wall -Wextra -Werror -Wpedantic -Wconversion -Wshadow
    -fstack-protector-strong -fstack-clash-protection
    $<$<CONFIG:Release>:-D_FORTIFY_SOURCE=2>)

add_executable(ids_edge_daemon src/main.cpp)
target_link_libraries(ids_edge_daemon PRIVATE ids_edge_lib)
target_compile_options(ids_edge_daemon PRIVATE -Wall -Wextra -Werror -Wpedantic)
target_compile_options(ids_edge_daemon PRIVATE -fstack-protector-strong)
target_link_options(ids_edge_daemon PRIVATE
    $<$<CONFIG:Release>:-Wl,-z,relro,-z,now>
    $<$<CONFIG:Release>:-pie>)

if(IDS_EDGE_BUILD_TESTS)
    enable_testing()
    add_executable(ids_edge_tests tests/test_edge_daemon.cpp)
    target_link_libraries(ids_edge_tests PRIVATE ids_edge_lib)
    target_compile_options(ids_edge_tests PRIVATE -Wall -Wextra -Werror -Wpedantic)
    add_test(NAME ids_edge_tests COMMAND ids_edge_tests)
endif()

install(TARGETS ids_edge_daemon RUNTIME DESTINATION bin)
install(FILES systemd/ids-edge.service DESTINATION lib/systemd/system)
