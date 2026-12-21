
# SPDX-License-Identifier: BSD-2-Clause

find_program(BPF_CLANG NAMES clang REQUIRED)
find_program(BPFTOOL NAMES bpftool REQUIRED)

find_package(PkgConfig REQUIRED)

pkg_check_modules(
    # Bounded ring-buffer consumption requires libbpf 1.5 or newer.
    LIBBPF REQUIRED IMPORTED_TARGET libbpf>=1.5
)

set(
    BPF_VMLINUX_BTF
    "/sys/kernel/btf/vmlinux"
    CACHE FILEPATH
    "Kernel BTF used to generate vmlinux.h"
)

set(
    BPF_GENERATED_DIR
    "${CMAKE_BINARY_DIR}/generated/bpf"
)

file(MAKE_DIRECTORY "${BPF_GENERATED_DIR}")

add_custom_command(
    OUTPUT "${BPF_GENERATED_DIR}/vmlinux.h"

    COMMAND /bin/sh -c
        "\"${BPFTOOL}\" btf dump file \"${BPF_VMLINUX_BTF}\" format c > \"${BPF_GENERATED_DIR}/vmlinux.h.tmp\""

    COMMAND "${CMAKE_COMMAND}" -E rename
        "${BPF_GENERATED_DIR}/vmlinux.h.tmp"
        "${BPF_GENERATED_DIR}/vmlinux.h"

    DEPENDS "${BPF_VMLINUX_BTF}"

    VERBATIM
)

add_custom_target(
    bpf_vmlinux
    DEPENDS "${BPF_GENERATED_DIR}/vmlinux.h"
)

function(add_bpf_skeleton NAME SOURCE)
    get_filename_component(
        SOURCE "${SOURCE}" ABSOLUTE
    )

    set(
        OBJECT
        "${BPF_GENERATED_DIR}/${NAME}.bpf.o"
    )

    set(
        SKELETON
        "${BPF_GENERATED_DIR}/${NAME}.skel.h"
    )

    set(
        DEPFILE
        "${OBJECT}.d"
    )

    add_custom_command(
        OUTPUT "${OBJECT}"
    
        COMMAND "${BPF_CLANG}"
            -target bpfel
            -D__TARGET_ARCH_x86
            -O2
            -g
            -Wall
            -Wextra
            -Wno-unused-parameter
            -I "${BPF_GENERATED_DIR}"
            -I "${PROJECT_SOURCE_DIR}/bpf/include"
            -I "${PROJECT_SOURCE_DIR}/protocol/kernel_abi"
            -MD
            -MF "${DEPFILE}"
            -c "${SOURCE}"
            -o "${OBJECT}"
    
        DEPENDS
            "${SOURCE}"
            "${BPF_GENERATED_DIR}/vmlinux.h"
    
        DEPFILE "${DEPFILE}"
    
        COMMENT "Compiling ${NAME}.bpf.o"
    
        VERBATIM
    )

    add_custom_command(
        OUTPUT "${SKELETON}"

        COMMAND /bin/sh -c
            "\"${BPFTOOL}\" gen skeleton \"${OBJECT}\" > \"${SKELETON}.tmp\""

        COMMAND "${CMAKE_COMMAND}" -E rename
            "${SKELETON}.tmp"
            "${SKELETON}"

        DEPENDS "${OBJECT}"

        VERBATIM
    )

    add_custom_target(
        ${NAME}_skeleton
        DEPENDS "${SKELETON}"
    )

    add_dependencies(
        ${NAME}_skeleton
        bpf_vmlinux
    )
endfunction()
