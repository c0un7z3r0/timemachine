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
