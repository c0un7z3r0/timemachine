cmake_minimum_required(VERSION 3.22)
project(timemachine VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Подключение пользовательских CMake-модулей
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

option(TM_BUILD_TESTS "Сборка unit и integration тестов" OFF)
option(TM_BUILD_BENCHMARKS "Сборка бенчмарков" OFF)
option(TM_BUILD_FUZZ "Сборка фаззинг-тестов (требуется Clang)" OFF)
option(TM_BUILD_ANALYZER "Сборка Rust-анализатора через Cargo" OFF)
option(TM_ENABLE_SANITIZERS "Включить ASan и UBSan" OFF)

include(CompilerOptions)
include(Sanitizers)
include(BPF)

# 1. Сборка eBPF-программ и генерация .skel.h заголовков
set(BPF_PROBES
    process
    memory
    network
    filesystem
    scheduler
)
build_bpf_probes(
    TARGET timemachine_bpf
    PROBES ${BPF_PROBES}
    SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/bpf/probes"
    INCLUDE_DIRS "${CMAKE_CURRENT_SOURCE_DIR}/bpf/include" "${CMAKE_CURRENT_SOURCE_DIR}/protocol/kernel_abi"
    OUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated/bpf"
)

# 2. Сборка C++ демона
if(TM_BUILD_TESTS)
    enable_testing()
endif()
add_subdirectory(daemon)

# 3. Интеграция Rust-анализатора (analyzer/)
if(TM_BUILD_ANALYZER)
    find_program(CARGO_EXECUTABLE cargo REQUIRED)
    set(RUST_BUILD_TYPE $<$<CONFIG:Release>:--release>)
    add_custom_target(timemachine_analyzer ALL
        COMMAND ${CARGO_EXECUTABLE} build ${RUST_BUILD_TYPE} --manifest-path "${CMAKE_CURRENT_SOURCE_DIR}/analyzer/Cargo.toml"
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/analyzer"
        COMMENT "Сборка Rust-анализатора (Cargo)..."
    )
endif()

# 4. Установка (демон и systemd-юниты)
#install(TARGETS timemachine-daemon RUNTIME DESTINATION bin)
#install(DIRECTORY packaging/systemd/ DESTINATION lib/systemd/system)
