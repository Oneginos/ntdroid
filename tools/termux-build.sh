#!/data/data/com.termux/files/usr/bin/bash
# Build and test ntdroid natively on the phone (no root).
#   bash tools/termux-build.sh
set -euo pipefail
cd "$(dirname "$0")/.."

pkg install -y clang cmake make lld >/dev/null

echo "== device =="
echo "model   $(getprop ro.product.model)"
echo "soc     $(getprop ro.soc.model)"
echo "kernel  $(uname -r)"
echo "android $(getprop ro.build.version.release)"

cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo >/dev/null
cmake --build build

if command -v lld-link >/dev/null; then
  tests/fake_ntdll/build.sh build/fake_ntdll.dll
fi

if [ -f build/fake_ntdll.dll ]; then
  echo "== selftest (patching path) =="
  ./build/ntdroid selftest build/fake_ntdll.dll
  echo "== selftest (with seccomp backstop) =="
  ./build/ntdroid selftest build/fake_ntdll.dll --seccomp
else
  echo "no lld-link: copy build/fake_ntdll.dll from the Codespace to test"
fi

if [ -f winimg/System32/ntdll.dll ]; then
  echo "== real ntdll =="
  ./build/ntdroid probe winimg/System32/ntdll.dll --table syscalls.csv
fi
