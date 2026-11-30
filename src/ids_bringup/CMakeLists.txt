cmake_minimum_required(VERSION 3.8)
project(ids_bringup)

find_package(ament_cmake REQUIRED)

# Install launch files
install(DIRECTORY launch/
  DESTINATION share/${PROJECT_NAME}/launch
)

# Install world files
install(DIRECTORY worlds/
  DESTINATION share/${PROJECT_NAME}/worlds
)

# Install robot models
install(DIRECTORY models/
  DESTINATION share/${PROJECT_NAME}/models
)

# Install resource directory (URDFs)
install(DIRECTORY resource/
  DESTINATION share/${PROJECT_NAME}/resource
)

find_package(webots_ros2_driver REQUIRED)
find_package(rclcpp REQUIRED)
find_package(geometry_msgs REQUIRED)
find_package(pluginlib REQUIRED)

add_library(drone_plugin SHARED src/drone_plugin.cpp)
target_include_directories(drone_plugin PRIVATE src)
ament_target_dependencies(drone_plugin webots_ros2_driver rclcpp geometry_msgs pluginlib)

install(TARGETS drone_plugin
  DESTINATION lib
)

# Export plugin description
install(FILES drone_plugin.xml
  DESTINATION share/${PROJECT_NAME}
)

ament_package()
