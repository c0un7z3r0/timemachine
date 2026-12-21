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
    ../src/storage/incident_storage.cpp
    ../src/storage/crc32c.cpp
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

# Inject interrupted writes and a directory-sync failure via the test linker.
# No fault-injection branch is compiled into the production writer.
target_link_options(
    incident_controller_test
    PRIVATE
        -Wl,--wrap=writev
        -Wl,--wrap=fsync
)

add_test(
    NAME incident_controller
    COMMAND incident_controller_test
)

# A synchronization regression must fail CI instead of blocking indefinitely.
set_tests_properties(incident_controller PROPERTIES TIMEOUT 60)
# Generate a cross-language fixture using the production recorder and writer.
# This executable needs neither a BPF skeleton nor libbpf at link time.
add_executable(incident_fixture
    integration/incident_fixture.cpp
    ../src/recorder/chunk_pool.cpp
    ../src/recorder/chunked_flight_recorder.cpp
    ../src/storage/incident_storage.cpp
    ../src/storage/crc32c.cpp
)

target_include_directories(
    incident_fixture
    PRIVATE
        ../include
        "${PROJECT_SOURCE_DIR}/protocol/kernel_abi"
)

target_compile_options(
    incident_fixture
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wshadow
)

# Startup policy tests do not depend on generated skeletons or libbpf.
add_executable(daemon_options_test unit/daemon_options_test.cpp)
target_include_directories(daemon_options_test PRIVATE ../include)
target_compile_options(daemon_options_test PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wshadow
)
add_test(NAME daemon_options COMMAND daemon_options_test)
