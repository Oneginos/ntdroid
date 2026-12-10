#!/usr/bin/env bash
# Pull System32 files out of YOUR Windows 11 ARM64 ISO into winimg/ (git-ignored).
#   tools/extract-ntdll.sh Win11_ARM64.iso [index]
# Needs: p7zip-full, wimtools (both in the devcontainer).
set -euo pipefail
export WIMLIB_IMAGEX_IGNORE_CASE=1
iso="${1:?usage: $0 <Win11 ARM64 .iso> [wim index]}"
index="${2:-1}"
root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/winimg"
mkdir -p "$out/System32"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

wim=""
for name in install.wim install.esd; do
  if 7z l "$iso" "sources/$name" | grep -q "$name"; then
    7z e -y -o"$tmp" "$iso" "sources/$name" >/dev/null
    wim="$tmp/$name"
    break
  fi
done
[ -n "$wim" ] || { echo "no sources/install.wim or install.esd in $iso"; exit 1; }

echo "editions in this image:"
wimlib-imagex info "$wim" | grep -E "^(Index|Name|Architecture)" || true

# ntdll first; the rest are next on the boot path (milestone 3+).
for f in ntdll.dll kernelbase.dll kernel32.dll smss.exe csrss.exe; do
  wimlib-imagex extract "$wim" "$index" "/Windows/System32/$f" \
      --dest-dir="$out/System32" --no-acls >/dev/null && echo "extracted $f"
done
echo "done -> $out/System32"
