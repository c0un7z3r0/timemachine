
# SPDX-License-Identifier: BSD-2-Clause

cmake_minimum_required(VERSION 3.28)

project(
    TimeMachine
    VERSION 0.1.0
    LANGUAGES C CXX
)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(CTest)

option(
    TIMEMACHINE_BUILD_DAEMON
    "Build Time Machine daemon"
    ON
)

option(
    BUILD_TESTING
    "Test Time Machine daemon"
    ON
)

if(TIMEMACHINE_BUILD_DAEMON)
    include(cmake/BPF.cmake)
    add_subdirectory(daemon)
endif()

add_subdirectory(workloads)
