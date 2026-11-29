cmake_minimum_required(VERSION 3.21)

project(DriveMonitorCpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_CONFIGURATION_TYPES AND NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

find_package(Qt6 6.5 REQUIRED COMPONENTS Core Gui Widgets)

qt_add_executable(DriveMonitorCpp WIN32
    drive_monitor_cpp.cpp
)

qt_add_resources(DriveMonitorCpp "vazirmatn_fonts"
    PREFIX "/fonts"
    BASE "${CMAKE_CURRENT_SOURCE_DIR}/assets/fonts"
    FILES
        assets/fonts/Vazirmatn-Regular.ttf
        assets/fonts/Vazirmatn-Bold.ttf
        assets/fonts/OFL.txt
)

target_link_libraries(DriveMonitorCpp PRIVATE
    Qt6::Core
    Qt6::Gui
    Qt6::Widgets
)

if(WIN32)
    target_link_libraries(DriveMonitorCpp PRIVATE Advapi32)
endif()

add_custom_command(TARGET DriveMonitorCpp POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_CURRENT_SOURCE_DIR}/assets/fonts/OFL.txt"
        "$<TARGET_FILE_DIR:DriveMonitorCpp>/OFL.txt"
)
