# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Yama Narendra Reddy

cmake_minimum_required(VERSION 3.16)

# Include Core-IDS directly from libs/ids_core_embedded as a first-class ESP-IDF component.
# External user projects set this path to their checkout (or place Core-IDS under components/).
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/../../libs/ids_core_embedded")

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(esp32_devkit_rover_buzzer)
