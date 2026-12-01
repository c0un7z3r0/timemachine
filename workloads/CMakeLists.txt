# SPDX-License-Identifier: BSD-2-Clause

add_executable(process_churn
    process_churn.cpp
)

target_compile_options(
    process_churn
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wshadow
)
