# ntdroid

Real Windows 11 ARM64 running as an Android app. No emulation, no VM, no root.

Windows ARM64 code is already ARM64, the same as the phone's CPU, so it runs
directly. ntdroid stands in for the NT kernel underneath it, the same idea as
iDroid (tiann) uses for iOS, but built to run on **any** kernel, including
5.10. First targets: Exynos/Xclipse phones (Galaxy S23 FE on kernel 5.10.240,
Galaxy A56).

> Private, work in progress. **Never commit Microsoft files.** You bring your
> own Windows 11 ARM64 ISO and license; `winimg/` and `*.dll` are git-ignored.

## How it works

| Piece | What it does |
|---|---|
| `src/arena.c` | Reserves one 4 GB-aligned range for all Windows memory (fits Android's 39-bit address space). |
| `src/pe.c` | Loads ARM64 PE images: maps sections, applies relocations, reads exports, sets page protections. |
| `src/syscall.c` | Rewrites every ntdll stub `svc #N; ret` into `movz x17,#N; b veneer`, so Windows syscalls become plain calls into our dispatcher. Handlers are bound **by name**, since Windows renumbers syscalls between builds. Logs a census of every call. |
| `src/entry.S` | The crossings. Keeps x18 = TEB inside Windows code (our C is built with `-ffixed-x18`). |
| `src/seccomp_trap.c` | Backstop: any `svc` executed inside the arena that patching missed is trapped via seccomp + SIGSYS and dispatched. Needs no root, works since Linux 3.5. |

Why this beats a kernel-version requirement: neither path needs anything newer than Linux 3.5.

## Build & test

**Codespace** (x86_64, runs ARM64 builds through qemu):

```bash
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=cmake/aarch64-linux-gnu.cmake
cmake --build build
tests/fake_ntdll/build.sh build/fake_ntdll.dll   # ARM64 test DLL, no MS code
qemu-aarch64 build/ntdroid selftest build/fake_ntdll.dll
```

**Phone** (Termux):

```bash
bash tools/termux-build.sh      # builds, runs selftest with and without --seccomp
```

The seccomp backstop can only be tested on a real device; qemu-user can't run it.

## Your Windows image

1. Download the official Windows 11 ARM64 ISO from Microsoft.
2. In the Codespace: `tools/extract-ntdll.sh Win11_ARM64.iso`, which writes to `winimg/System32/`.
3. Run `qemu-aarch64 build/ntdroid probe winimg/System32/ntdll.dll --table syscalls.csv -v`.

`probe` reports how many stubs were patched, any `Nt*` exports with an unexpected
shape, runs Windows' own `RtlComputeCrc32` (real Windows code executing) and
makes a real syscall round-trip through the patched stubs. `syscalls.csv` is
the full syscall table of your build, the starting point for the census.

See [docs/ROADMAP.md](docs/ROADMAP.md).
