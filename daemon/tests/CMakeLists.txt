# SPDX-License-Identifier: BSD-2-Clause

# Exercise retention across live-history eviction.
add_executable(incident_retention_test
    unit/incident_retention_test.cpp
    ../src/recorder/chunk_pool.cpp
    ../src/recorder/chunked_flight_recorder.cpp
    ../src/incident/incident_engine.cpp
)

target_include_directories(
    incident_retention_test
    PRIVATE
        ../include
        "${PROJECT_SOURCE_DIR}/protocol/kernel_abi"
)

target_compile_options(
    incident_retention_test
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wshadow
)

add_test(
    NAME incident_retention
    COMMAND incident_retention_test
)

# Test the real coordinator and worker without loading or attaching BPF.
add_executable(incident_controller_test
    unit/incident_controller_test.cpp
    ../src/recorder/chunk_pool.cpp
    ../src/recorder/chunked_flight_recorder.cpp
    ../src/incident/incident_engine.cpp
    ../src/incident/incident_controller.cpp
    ../src/storage/storage_worker.cpp
)

target_include_directories(
    incident_controller_test
    PRIVATE
        ../include
        "${PROJECT_SOURCE_DIR}/protocol/kernel_abi"
)

target_compile_options(
    incident_controller_test
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wshadow
)

target_link_libraries(
    incident_controller_test
    PRIVATE
        Threads::Threads
)

add_test(
    NAME incident_controller
    COMMAND incident_controller_test
)

# A synchronization regression must fail CI instead of blocking indefinitely.
set_tests_properties(incident_controller PROPERTIES TIMEOUT 60)
