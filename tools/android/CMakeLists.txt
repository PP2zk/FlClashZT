cmake_minimum_required(VERSION 3.22)
project(zerotiercore LANGUAGES CXX)

set(vendor "${ZEROTIER_SOURCE}/ext")
set(metrics "${vendor}/prometheus-cpp-lite-1.0")
file(GLOB sources "${ZEROTIER_SOURCE}/node/*.cpp")
add_library(zerotiercore STATIC
    ${sources}
    lan_probe.cpp
    "${ZEROTIER_SOURCE}/osdep/OSUtils.cpp"
    "${metrics}/simpleapi/src/simpleapi.cpp"
)
target_include_directories(zerotiercore SYSTEM PRIVATE
    "${ZEROTIER_SOURCE}"
    "${vendor}"
    "${metrics}/core/include"
    "${metrics}/simpleapi/include"
    "${metrics}/3rdparty/http-client-lite/include"
)
set_target_properties(zerotiercore PROPERTIES
    CXX_STANDARD 17
    POSITION_INDEPENDENT_CODE ON
    ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
)
