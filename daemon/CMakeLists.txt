
# SPDX-License-Identifier: BSD-2-Clause

add_bpf_skeleton(
    process
    "${PROJECT_SOURCE_DIR}/bpf/probes/process.bpf.c"
)

add_executable(
    timemachined
    src/main.cpp
)

add_dependencies(
    timemachined
    process_skeleton
)

target_include_directories(
    timemachined
    PRIVATE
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
