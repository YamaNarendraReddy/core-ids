# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy

cmake_minimum_required(VERSION 3.16)
project(ids_attacks)

if(CMAKE_COMPILER_IS_GNUCXX OR CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  add_compile_options(-Wall -Wextra -Werror -Wpedantic -O2)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(ament_cmake REQUIRED)
find_package(rclcpp REQUIRED)
find_package(geometry_msgs REQUIRED)
find_package(sensor_msgs REQUIRED)
find_package(nav_msgs REQUIRED)

foreach(tgt dos_attack_node rogue_cmd_node spoof_scan_node stealth_drift_node)
  add_executable(${tgt} src/${tgt}.cpp)
  ament_target_dependencies(${tgt} rclcpp geometry_msgs sensor_msgs nav_msgs)
  install(TARGETS ${tgt} DESTINATION lib/${PROJECT_NAME})
endforeach()

ament_package()
