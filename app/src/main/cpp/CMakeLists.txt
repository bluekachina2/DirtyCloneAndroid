cmake_minimum_required(VERSION 3.22.1)
project(dirtyclone C)

add_library(dirtyclone SHARED
    dirtyclone.c
    relay_ksu.c
)
target_compile_options(dirtyclone PRIVATE -O2 -Wall -Wextra -fno-omit-frame-pointer -march=armv8-a+crypto)
target_link_libraries(dirtyclone PRIVATE log)
