cmake_minimum_required(VERSION 3.16)
project(ntdroid C ASM)

if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
  message(FATAL_ERROR
    "ntdroid only builds for ARM64 (got ${CMAKE_SYSTEM_PROCESSOR}). "
    "In Codespaces use: cmake -B build -DCMAKE_TOOLCHAIN_FILE=cmake/aarch64-linux-gnu.cmake")
endif()

set(CMAKE_C_STANDARD 11)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

add_executable(ntdroid
  src/main.c
  src/arena.c
  src/pe.c
  src/syscall.c
  src/seccomp_trap.c
  src/entry.S)

# x18 belongs to Windows (TEB pointer); our C code must never use it.
target_compile_options(ntdroid PRIVATE -ffixed-x18 -Wall -Wextra -Wno-unused-parameter)
target_compile_definitions(ntdroid PRIVATE _GNU_SOURCE)
