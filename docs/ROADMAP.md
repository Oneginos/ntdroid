# Roadmap

Goal: real Windows 11 ARM64 desktop (Explorer + DWM) inside an Android app,
Exynos/Xclipse first, kernel 5.10+.

## M1 — Probe both phones  ⬜
- `bash tools/termux-build.sh` on the S23 FE (Exynos 2200, Xclipse 920, 5.10.240) and the A56.
- Record kernel, SoC, Android version, and whether `--seccomp` selftest passes.

## M2 — ntdll on the phone  ✅ scaffold / ⬜ real ntdll
- [x] PE32+ ARM64 loader, relocations, exports, protections
- [x] Stub patcher + veneer + dispatcher, name-bound handlers
- [x] x18/TEB discipline, stack args 9+
- [x] seccomp backstop (untested on device)
- [x] Selftest DLL + CI under qemu
- [ ] `probe` on real Windows 11 ntdll: confirm stub shape, dump `syscalls.csv`
- [ ] Handle ARM64X details if ntdll needs them (dynamic value relocs, EC view)

## M3 — First real process start
- Real KUSER_SHARED_DATA fields (version, time, processor features)
- PEB / RTL_USER_PROCESS_PARAMETERS / full TEB, initial stack
- Import resolver (kernelbase, kernel32), loader via ntdll's own `LdrInitializeThunk`
- Syscall census on the boot path: implement only what is actually called
- Core objects: handles, events, sections, files (mapped onto a virtual C:)

## M4 — Boot chain (headless)
- Registry hives from the image (SYSTEM, SOFTWARE) in an object manager
- Processes and threads: smss → csrss → wininit → services → winlogon
- ALPC (Windows' internal messaging) for csrss and services

## M5 — Graphics: Explorer on screen
- win32k syscalls (windows, input, messages)
- Display path: DWM's Direct3D → Vulkan on Xclipse; capability checks per GPU (920 RDNA2 vs A56's GPU)
- Android app shell: SurfaceView, touch → mouse/pen input

## M6 — Make it an app
- APK wrapping the runtime, first-run setup that imports the user's ISO
- Storage layout, background service, performance tuning
