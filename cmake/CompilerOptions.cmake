add_library(tm_compiler_options INTERFACE)
target_compile_options(tm_compiler_options INTERFACE
    -Wall
    -Wextra
    -Wpedantic
    -Wshadow
    -Wconversion
    -Wno-unused-parameter
)
