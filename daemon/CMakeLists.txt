
# SPDX-License-Identifier: BSD-2-Clause

find_package(Threads REQUIRED)

add_bpf_skeleton(
    process
    "${PROJECT_SOURCE_DIR}/bpf/probes/process.bpf.c"
)

# Separate skeleton is opened only for an explicitly enabled OOM source.
add_bpf_skeleton(
    oom
    "${PROJECT_SOURCE_DIR}/bpf/probes/oom.bpf.c"
)

add_executable(
    timemachined
    src/recorder/flight_recorder.cpp
    src/recorder/chunk_pool.cpp
    src/recorder/chunked_flight_recorder.cpp
    src/collector/process_collector.cpp
    src/collector/oom_collector.cpp
    src/storage/storage_worker.cpp
    src/storage/incident_storage.cpp
    src/storage/crc32c.cpp
    src/incident/incident_engine.cpp
    src/incident/incident_controller.cpp
    src/main.cpp
)

add_dependencies(
    timemachined
    process_skeleton
    oom_skeleton
)

target_include_directories(
    timemachined
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${PROJECT_SOURCE_DIR}/protocol/kernel_abi"
)

target_include_directories(
    timemachined
    SYSTEM PRIVATE
        "${BPF_GENERATED_DIR}"
)

target_link_libraries(
    timemachined
    PRIVATE
        PkgConfig::LIBBPF
        Threads::Threads
)

set(
    TIMEMACHINE_CPU_ARCH
    #"x86-64"
    "native"
    CACHE STRING
    "Target CPU architecture for the daemon"
)

target_compile_options(
    timemachined
    PRIVATE
        "-march=${TIMEMACHINE_CPU_ARCH}"
)

target_compile_options(
    timemachined
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wshadow
)

if(BUILD_TESTING)
    add_subdirectory(tests)
endif()
