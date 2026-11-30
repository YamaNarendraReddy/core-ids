cmake_minimum_required(VERSION 3.8)
project(ids_dashboard)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(CMAKE_COMPILER_IS_GNUCXX OR CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  add_compile_options(-Wall -Wextra -Wpedantic -O2)
endif()

find_package(ament_cmake REQUIRED)
find_package(rclcpp REQUIRED)
find_package(ids_msgs REQUIRED)
find_package(std_msgs REQUIRED)
find_package(geometry_msgs REQUIRED)

add_executable(dashboard_bridge src/dashboard_bridge.cpp)
ament_target_dependencies(dashboard_bridge rclcpp ids_msgs std_msgs geometry_msgs)
target_link_libraries(dashboard_bridge pthread)

install(TARGETS dashboard_bridge
  DESTINATION lib/${PROJECT_NAME}
)

install(DIRECTORY web/
  DESTINATION share/${PROJECT_NAME}/web
)

ament_package()
