cmake_minimum_required(VERSION 3.8)
project(ids_network)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(CMAKE_COMPILER_IS_GNUCXX OR CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  add_compile_options(-Wall -Wextra -O2)
endif()

find_package(ament_cmake REQUIRED)
find_package(rclcpp REQUIRED)
find_package(std_msgs REQUIRED)
find_package(ids_msgs REQUIRED)
find_package(Armadillo REQUIRED)
find_package(OpenMP)

# mlpack 4.x on Ubuntu: headers at /usr/include, no cmake config shipped
set(MLPACK_INCLUDE_DIR /usr/include)
find_library(MLPACK_LIB mlpack HINTS /usr/lib/x86_64-linux-gnu)

# ── Offline training tool ─────────────────────────────────────────────────────
add_executable(train_network_model src/train_network_model.cpp)
target_include_directories(train_network_model PRIVATE
  ${MLPACK_INCLUDE_DIR} ${ARMADILLO_INCLUDE_DIRS})
target_link_libraries(train_network_model
  ${ARMADILLO_LIBRARIES} stdc++fs)
if(MLPACK_LIB)
  target_link_libraries(train_network_model ${MLPACK_LIB})
endif()
if(OpenMP_CXX_FOUND)
  target_link_libraries(train_network_model OpenMP::OpenMP_CXX)
endif()

# ── Runtime ROS 2 node ────────────────────────────────────────────────────────
add_executable(network_monitor_node src/network_monitor_node.cpp)
ament_target_dependencies(network_monitor_node rclcpp std_msgs ids_msgs)
target_include_directories(network_monitor_node PRIVATE
  ${MLPACK_INCLUDE_DIR} ${ARMADILLO_INCLUDE_DIRS})
target_link_libraries(network_monitor_node
  ${ARMADILLO_LIBRARIES} stdc++fs)
if(MLPACK_LIB)
  target_link_libraries(network_monitor_node ${MLPACK_LIB})
endif()
if(OpenMP_CXX_FOUND)
  target_link_libraries(network_monitor_node OpenMP::OpenMP_CXX)
endif()

install(TARGETS train_network_model network_monitor_node
  DESTINATION lib/${PROJECT_NAME}
)

ament_package()
