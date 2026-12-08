# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy

cmake_minimum_required(VERSION 3.16)
project(ids_dashboard)

if(CMAKE_COMPILER_IS_GNUCXX OR CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  add_compile_options(-Wall -Wextra -Werror -Wpedantic -O2)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(ament_cmake REQUIRED)
find_package(rclcpp REQUIRED)
find_package(ament_index_cpp REQUIRED)
find_package(ids_msgs REQUIRED)

add_executable(dashboard_bridge src/dashboard_bridge.cpp)
ament_target_dependencies(dashboard_bridge rclcpp ament_index_cpp ids_msgs)
target_link_libraries(dashboard_bridge pthread)

install(TARGETS dashboard_bridge DESTINATION lib/${PROJECT_NAME})
install(DIRECTORY web/ DESTINATION share/${PROJECT_NAME}/web)

ament_package()
