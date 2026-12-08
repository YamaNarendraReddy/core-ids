# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy

cmake_minimum_required(VERSION 3.16)
project(ids_bringup)

find_package(ament_cmake REQUIRED)

install(DIRECTORY launch config resource rviz
  DESTINATION share/${PROJECT_NAME}
)

install(PROGRAMS
  scripts/setup_sros2.sh
  scripts/e2e_verify_ros2.sh
  DESTINATION lib/${PROJECT_NAME}
)

ament_package()
