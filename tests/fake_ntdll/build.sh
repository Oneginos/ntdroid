#!/usr/bin/env bash
# Build fake_ntdll.dll (ARM64 PE) with clang + lld-link. No Windows SDK needed.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:-$here/../../build/fake_ntdll.dll}"
mkdir -p "$(dirname "$out")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

T=--target=aarch64-pc-windows-msvc
clang $T -O2 -ffreestanding -fno-builtin -fno-stack-protector \
      -c "$here/fake.c" -o "$tmp/fake.o"
clang $T -c "$here/stubs.S" -o "$tmp/stubs.o"

# /base far from anywhere we map, so relocations always run.
lld-link /dll /noentry /nodefaultlib /machine:arm64 /base:0x180000000 \
         /out:"$out" "$tmp/fake.o" "$tmp/stubs.o" \
         /export:NtQuerySystemTime /export:ZwQuerySystemTime \
         /export:NtFakeUnimplemented /export:NtNtdroidTestArgs \
         /export:TestTeb /export:TestRawSvc
echo "built $out"
