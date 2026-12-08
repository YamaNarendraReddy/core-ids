# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy

cmake_minimum_required(VERSION 3.16)
project(ids_network)

if(CMAKE_COMPILER_IS_GNUCXX OR CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  add_compile_options(-Wall -Wextra -Werror -Wpedantic -O2)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(ament_cmake REQUIRED)
find_package(rclcpp REQUIRED)
find_package(diagnostic_msgs REQUIRED)
find_package(ids_msgs REQUIRED)

set(IDS_EMBEDDED_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(IDS_EMBEDDED_NO_EXCEPTIONS OFF CACHE BOOL "" FORCE)
add_subdirectory(../../libs/ids_core_embedded ids_core_embedded_build EXCLUDE_FROM_ALL)

add_executable(network_monitor_node
  src/network_monitor_node.cpp
  ../../platform/linux_edge_ids/src/linux_net_monitor.cpp
  ../../platform/linux_edge_ids/src/transports.cpp
)
target_include_directories(network_monitor_node PRIVATE
  ../../libs/ids_core_embedded/include
  ../../platform/linux_edge_ids/include
)
ament_target_dependencies(network_monitor_node rclcpp diagnostic_msgs ids_msgs)
target_link_libraries(network_monitor_node ids_core_embedded pthread)

install(TARGETS network_monitor_node
  DESTINATION lib/${PROJECT_NAME}
)

ament_package()
