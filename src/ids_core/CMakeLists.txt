cmake_minimum_required(VERSION 3.8)
project(ids_core)

if(CMAKE_COMPILER_IS_GNUCXX OR CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  add_compile_options(-Wall -Wextra -Wpedantic -O2)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(ament_cmake REQUIRED)
find_package(rclcpp REQUIRED)
find_package(std_msgs REQUIRED)
find_package(sensor_msgs REQUIRED)
find_package(geometry_msgs REQUIRED)
find_package(nav_msgs REQUIRED)
find_package(tf2_ros REQUIRED)
find_package(visualization_msgs REQUIRED)

include_directories(include)

# IDS Core Node
add_executable(ids_core_node src/ids_core_node.cpp)
ament_target_dependencies(ids_core_node
  rclcpp std_msgs sensor_msgs geometry_msgs nav_msgs visualization_msgs)

# Benchmarking & Profiling Tool (Phase 5.2)
add_executable(benchmark_ids src/benchmark_ids.cpp)

# Cryptographic Audit Log Verifier Tool
add_executable(verify_audit_log src/verify_audit_log.cpp)

# Autonomous Drone Patrol & Odometry Engine
add_executable(drone_patrol_node src/drone_patrol_node.cpp)
ament_target_dependencies(drone_patrol_node rclcpp geometry_msgs nav_msgs std_msgs tf2_ros sensor_msgs)

install(TARGETS
  ids_core_node
  benchmark_ids
  verify_audit_log
  drone_patrol_node
  DESTINATION lib/${PROJECT_NAME}
)

if(BUILD_TESTING)
  find_package(ament_lint_auto REQUIRED)
  set(ament_cmake_copyright_FOUND TRUE)
  set(ament_cmake_cpplint_FOUND TRUE)
  ament_lint_auto_find_test_dependencies()
endif()

ament_package()
