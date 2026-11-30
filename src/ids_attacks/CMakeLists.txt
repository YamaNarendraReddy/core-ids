cmake_minimum_required(VERSION 3.8)
project(ids_attacks)

if(CMAKE_COMPILER_IS_GNUCXX OR CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  add_compile_options(-Wall -Wextra -Wpedantic -O2)
endif()

find_package(ament_cmake REQUIRED)
find_package(rclcpp REQUIRED)
find_package(geometry_msgs REQUIRED)
find_package(sensor_msgs REQUIRED)

# DoS Attack Node
add_executable(dos_attack_node src/dos_attack_node.cpp)
ament_target_dependencies(dos_attack_node rclcpp geometry_msgs)

# Sensor Spoofing Node
add_executable(spoof_scan_node src/spoof_scan_node.cpp)
ament_target_dependencies(spoof_scan_node rclcpp sensor_msgs)

# Rogue Command Node
add_executable(rogue_cmd_node src/rogue_cmd_node.cpp)
ament_target_dependencies(rogue_cmd_node rclcpp geometry_msgs)

# Extreme Weather Node
add_executable(weather_disturbance_node src/weather_disturbance_node.cpp)
ament_target_dependencies(weather_disturbance_node rclcpp geometry_msgs)

install(TARGETS
  dos_attack_node
  spoof_scan_node
  rogue_cmd_node
  weather_disturbance_node
  DESTINATION lib/${PROJECT_NAME}
)

if(BUILD_TESTING)
  find_package(ament_lint_auto REQUIRED)
  set(ament_cmake_copyright_FOUND TRUE)
  set(ament_cmake_cpplint_FOUND TRUE)
  ament_lint_auto_find_test_dependencies()
endif()

ament_package()
