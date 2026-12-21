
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
elseif(BUILD_TESTING)
    # The recorder, storage and CLI policy tests have no BPF dependencies.
    # Preserve the daemon/tests binary path in a userspace-only build.
    find_package(Threads REQUIRED)
    add_subdirectory(daemon/tests)
endif()

add_subdirectory(workloads)
