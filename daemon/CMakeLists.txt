# Собираем исходники ядра демона (без main.cpp)
file(GLOB_RECURSE DAEMON_CORE_SOURCES
    "src/bpf/*.cpp"
    "src/collector/*.cpp"
    "src/recorder/*.cpp"
    "src/incident/*.cpp"
    "src/storage/*.cpp"
    "src/control/*.cpp"
)

add_library(timemachine_core STATIC ${DAEMON_CORE_SOURCES})

target_include_directories(timemachine_core
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${CMAKE_SOURCE_DIR}/protocol"
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

# Подключаем сгенерированные BPF-скелетоны и libbpf
target_link_libraries(timemachine_core
    PUBLIC
        timemachine_bpf
        tm_compiler_options
        tm_sanitizers
)

# Исполняемый файл демона
add_executable(timemachine-daemon src/main.cpp)
target_link_libraries(timemachine-daemon PRIVATE timemachine_core)

# Тесты
if(TM_BUILD_TESTS)
    # Например, через Catch2 или GTest
    # find_package(GTest REQUIRED)
    add_subdirectory(tests/unit)
    add_subdirectory(tests/integration)
endif()

# Бенчмарки
if(TM_BUILD_BENCHMARKS)
    add_subdirectory(benchmarks)
endif()

# Фаззинг (libFuzzer)
if(TM_BUILD_FUZZ)
    add_subdirectory(tests/fuzz)
endif()
