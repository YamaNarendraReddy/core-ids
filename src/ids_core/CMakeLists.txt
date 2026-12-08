# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy

cmake_minimum_required(VERSION 3.16)
project(ids_core)

if(CMAKE_COMPILER_IS_GNUCXX OR CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  add_compile_options(-Wall -Wextra -Werror -Wpedantic -O2)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(ament_cmake REQUIRED)
find_package(rclcpp REQUIRED)
find_package(rclcpp_lifecycle REQUIRED)
find_package(lifecycle_msgs REQUIRED)
find_package(diagnostic_msgs REQUIRED)
find_package(geometry_msgs REQUIRED)
find_package(nav_msgs REQUIRED)
find_package(sensor_msgs REQUIRED)
find_package(visualization_msgs REQUIRED)
find_package(tf2_ros REQUIRED)
find_package(ids_msgs REQUIRED)

set(IDS_EMBEDDED_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(IDS_EMBEDDED_NO_EXCEPTIONS OFF CACHE BOOL "" FORCE)
add_subdirectory(../../libs/ids_core_embedded ids_core_embedded_build EXCLUDE_FROM_ALL)

add_library(ids_core_ros2 STATIC
  src/ids_lifecycle_node.cpp
  ../../platform/linux_edge_ids/src/persistent_audit.cpp
  ../../platform/linux_edge_ids/src/transports.cpp
)
target_include_directories(ids_core_ros2 PUBLIC
  include
  ../../libs/ids_core_embedded/include
  ../../platform/linux_edge_ids/include
)
ament_target_dependencies(ids_core_ros2
  rclcpp
  rclcpp_lifecycle
  lifecycle_msgs
  diagnostic_msgs
  geometry_msgs
  nav_msgs
  sensor_msgs
  visualization_msgs
  ids_msgs
)
target_link_libraries(ids_core_ros2 ids_core_embedded pthread)

add_executable(ids_core_node src/ids_core_node.cpp)
target_link_libraries(ids_core_node ids_core_ros2)
ament_target_dependencies(ids_core_node rclcpp rclcpp_lifecycle lifecycle_msgs)

add_executable(drone_patrol_node src/drone_patrol_node.cpp)
ament_target_dependencies(drone_patrol_node
  rclcpp geometry_msgs nav_msgs sensor_msgs tf2_ros ids_msgs)

add_executable(verify_audit_log src/verify_audit_log.cpp
  ../../platform/linux_edge_ids/src/persistent_audit.cpp)
target_include_directories(verify_audit_log PRIVATE
  ../../libs/ids_core_embedded/include
  ../../platform/linux_edge_ids/include)
target_link_libraries(verify_audit_log ids_core_embedded)

install(TARGETS
  ids_core_node
  drone_patrol_node
  verify_audit_log
  DESTINATION lib/${PROJECT_NAME}
)

if(BUILD_TESTING)
  find_package(ament_cmake_gtest REQUIRED)
  ament_add_gtest(test_ids_ros2 test/test_ids_ros2.cpp)
  target_link_libraries(test_ids_ros2 ids_core_ros2)
  ament_target_dependencies(test_ids_ros2
    rclcpp rclcpp_lifecycle lifecycle_msgs geometry_msgs nav_msgs sensor_msgs ids_msgs)
endif()

ament_package()
