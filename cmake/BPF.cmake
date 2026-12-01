find_program(CLANG_EXECUTABLE clang REQUIRED)
find_program(BPFTOOL_EXECUTABLE bpftool REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBBPF REQUIRED IMPORTED_TARGET libbpf)

# Определение архитектуры для макроса __TARGET_ARCH_<arch>
execute_process(
    COMMAND uname -m
    OUTPUT_VARIABLE UNAME_M
    OUTPUT_STRIP_TRAILING_WHITESPACE
)
if(UNAME_M STREQUAL "x86_64")
    set(BPF_TARGET_ARCH "x86")
elseif(UNAME_M STREQUAL "aarch64")
    set(BPF_TARGET_ARCH "arm64")
else()
    set(BPF_TARGET_ARCH "${UNAME_M}")
endif()

function(build_bpf_probes)
    cmake_parse_arguments(BPF "" "TARGET;SOURCE_DIR;OUT_DIR" "PROBES;INCLUDE_DIRS" ${ARGN})

    file(MAKE_DIRECTORY "${BPF_OUT_DIR}")
    set(SKEL_HEADERS "")

    set(INC_FLAGS "")
    foreach(DIR ${BPF_INCLUDE_DIRS})
        list(APPEND INC_FLAGS "-I${DIR}")
    endforeach()

    foreach(PROBE ${BPF_PROBES})
        set(SRC_FILE "${BPF_SOURCE_DIR}/${PROBE}.bpf.c")
        set(OBJ_FILE "${BPF_OUT_DIR}/${PROBE}.bpf.o")
        set(SKEL_FILE "${BPF_OUT_DIR}/${PROBE}.skel.h")

        # Шаг 1: Компиляция BPF байткода
        add_custom_command(
            OUTPUT "${OBJ_FILE}"
            COMMAND ${CLANG_EXECUTABLE}
                -g -O2 -target bpf
                -D__TARGET_ARCH_${BPF_TARGET_ARCH}
                ${INC_FLAGS}
                -c "${SRC_FILE}"
                -o "${OBJ_FILE}"
            DEPENDS "${SRC_FILE}"
            COMMENT "[eBPF] Компиляция ${PROBE}.bpf.c"
        )

        # Шаг 2: Генерация скелетона через bpftool
        add_custom_command(
            OUTPUT "${SKEL_FILE}"
            COMMAND ${BPFTOOL_EXECUTABLE} gen skeleton "${OBJ_FILE}" > "${SKEL_FILE}"
            DEPENDS "${OBJ_FILE}"
            COMMENT "[eBPF] Генерация скелетона ${PROBE}.skel.h"
        )

        list(APPEND SKEL_HEADERS "${SKEL_FILE}")
    endforeach()

    # Интерфейсная цель для удобной привязки к демону
    add_custom_target(${BPF_TARGET}_gen DEPENDS ${SKEL_HEADERS})
    add_library(${BPF_TARGET} INTERFACE)
    add_dependencies(${BPF_TARGET} ${BPF_TARGET}_gen)
    target_include_directories(${BPF_TARGET} INTERFACE "${BPF_OUT_DIR}")
    target_link_libraries(${BPF_TARGET} INTERFACE PkgConfig::LIBBPF elf z)
endfunction()
