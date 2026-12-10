# Cross-compile from an x86_64 Codespace; run the result with qemu-aarch64.
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR aarch64)
set(CMAKE_C_COMPILER   aarch64-linux-gnu-gcc)
set(CMAKE_ASM_COMPILER aarch64-linux-gnu-gcc)
# Static so qemu-aarch64 runs it without a sysroot.
set(CMAKE_EXE_LINKER_FLAGS_INIT "-static")
