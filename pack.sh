#!/usr/bin/env bash
# pack.sh - build and pack the AGH Core module (ARMv8 only).
#
# Usage:
#   ./pack.sh
#
# Output:
#   build/AGHCore_armv8.zip
#
# Requirements: xmake, Android NDK (ANDROID_NDK_HOME or Android SDK), and one of:
#   zip, 7z/7za, python3

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/build"
MODULE_DIR="$SCRIPT_DIR/module"
ARCH="armv8"

usage() {
  echo "Usage: $0"
}

case "${1:-}" in
  "")
    ;;
  -h|--help|help)
    usage
    exit 0
    ;;
  *)
    usage >&2
    exit 1
    ;;
esac

if [ "$#" -gt 1 ]; then
  usage >&2
  exit 1
fi

find_ndk() {
  local candidate
  for candidate in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}" "${NDK_HOME:-}"; do
    if [ -n "$candidate" ] && [ -d "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done

  local sdk
  for sdk in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" \
             "$HOME/Android/Sdk" "${LOCALAPPDATA:-}/Android/Sdk" \
             "/c/Android/Sdk" "/opt/android-sdk"; do
    if [ -n "$sdk" ] && [ -d "$sdk/ndk" ]; then
      local latest
      latest="$(ls -1 "$sdk/ndk" | sort | tail -n 1)"
      if [ -n "$latest" ]; then
        printf '%s\n' "$sdk/ndk/$latest"
        return 0
      fi
    fi
  done

  return 1
}

build_native() {
  command -v xmake >/dev/null 2>&1 || {
    echo "xmake not found. Install xmake first (for example: scoop install xmake)." >&2
    exit 1
  }
  local ndk api build_dir
  ndk="$(find_ndk)" || {
    echo "NDK not found. Set ANDROID_NDK_HOME (or install the NDK under \$ANDROID_HOME/ndk)." >&2
    exit 1
  }
  export ANDROID_NDK_HOME="$ndk"
  export ANDROID_NDK_ROOT="$ndk"
  api="${ANDROID_API_LEVEL:-24}"

  echo "Building native binaries with xmake (NDK: $ndk, API: $api)..."
  build_dir="$BUILD_DIR/xmake/$ARCH"
  mkdir -p "$build_dir" "$BUILD_DIR/native/$ARCH"
  (
    cd "$SCRIPT_DIR"
    xmake f -p android -a arm64-v8a -m release \
      --ndk_sdkver="$api" -o "$build_dir" -y
    xmake build -y
  )
}

if command -v zip >/dev/null 2>&1; then
  ZIP_TOOL="zip"
elif command -v 7z >/dev/null 2>&1; then
  ZIP_TOOL="7z"
elif command -v 7za >/dev/null 2>&1; then
  ZIP_TOOL="7za"
elif command -v python3 >/dev/null 2>&1; then
  ZIP_TOOL="python3"
else
  echo "Missing zip tool: install zip, 7-Zip (7z), or python3." >&2
  exit 1
fi

pack_zip() {
  local src_dir="$1"
  local out="$2"
  case "$ZIP_TOOL" in
    zip)
      (cd "$src_dir" && zip -r -9 "$out" .)
      ;;
    7z|7za)
      (cd "$src_dir" && "$ZIP_TOOL" a -tzip "$out" .)
      ;;
    python3)
      python3 - "$src_dir" "$out" <<'EOF'
import os, sys, zipfile
src, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for root, _, files in os.walk(src):
        for name in files:
            full = os.path.join(root, name)
            z.write(full, os.path.relpath(full, src))
EOF
      ;;
  esac
}

mkdir -p "$BUILD_DIR"

if [ "${SKIP_NATIVE_BUILD:-0}" != "1" ]; then
  build_native
fi

echo "Packing AGH Core module (using $ZIP_TOOL)..."
aghctl="$BUILD_DIR/native/$ARCH/aghctl"
aghcore="$BUILD_DIR/native/$ARCH/aghcore"
if [ ! -f "$aghctl" ] || [ ! -f "$aghcore" ]; then
  echo "Native binaries not found under $BUILD_DIR/native/$ARCH" >&2
  echo "Build them with ./pack.sh (or run SKIP_NATIVE_BUILD=1 ./pack.sh after a build)." >&2
  exit 1
fi

output="$BUILD_DIR/AGHCore_${ARCH}.zip"
rm -f "$output"

staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT

cp -a "$MODULE_DIR/." "$staging/"
mkdir -p "$staging/bin"
cp -f "$aghctl" "$staging/bin/aghctl"
cp -f "$aghcore" "$staging/bin/aghcore"
chmod +x "$staging/bin/aghctl" "$staging/bin/aghcore"

pack_zip "$staging" "$output"
rm -rf "$staging"
trap - EXIT
echo "Packed (aghcore): $output"

echo "Packing completed successfully."
