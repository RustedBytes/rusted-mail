#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
JNI_LIBS_DIR="$ROOT_DIR/android/src/main/jniLibs"
LOCAL_PROPERTIES="$ROOT_DIR/local.properties"

read_local_property() {
  local key="$1"
  if [[ ! -f "$LOCAL_PROPERTIES" ]]; then
    return 1
  fi
  awk -F= -v key="$key" '
    $1 == key {
      value = substr($0, length($1) + 2)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
      print value
      found = 1
      exit
    }
    END { if (!found) exit 1 }
  ' "$LOCAL_PROPERTIES"
}

find_latest_ndk() {
  local sdk_dir="$1"
  if [[ -z "$sdk_dir" || ! -d "$sdk_dir/ndk" ]]; then
    return 1
  fi
  find "$sdk_dir/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1
}

resolve_ndk_home() {
  if [[ -n "${ANDROID_NDK_HOME:-}" ]]; then
    echo "$ANDROID_NDK_HOME"
    return
  fi
  if [[ -n "${NDK_HOME:-}" ]]; then
    echo "$NDK_HOME"
    return
  fi
  if ndk_dir="$(read_local_property "ndk.dir")"; then
    echo "$ndk_dir"
    return
  fi

  local sdk_dir="${ANDROID_HOME:-}"
  if [[ -z "$sdk_dir" ]]; then
    sdk_dir="$(read_local_property "sdk.dir" || true)"
  fi
  if ndk_dir="$(find_latest_ndk "$sdk_dir")"; then
    echo "$ndk_dir"
    return
  fi
  if [[ -n "$sdk_dir" && -d "$sdk_dir/ndk-bundle" ]]; then
    echo "$sdk_dir/ndk-bundle"
  fi
}

if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo is required" >&2
  exit 1
fi

if ! command -v cargo-ndk >/dev/null 2>&1; then
  echo "cargo-ndk is required: cargo install cargo-ndk" >&2
  exit 1
fi

NDK_HOME_RESOLVED="$(resolve_ndk_home)"
if [[ -z "$NDK_HOME_RESOLVED" || ! -d "$NDK_HOME_RESOLVED" ]]; then
  echo "Android NDK not found." >&2
  echo "Set ANDROID_NDK_HOME/NDK_HOME, set ndk.dir in local.properties, or install an NDK under \$ANDROID_HOME/ndk." >&2
  exit 1
fi

HOST_TAG="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
case "$HOST_TAG" in
  darwin-arm64) HOST_TAG="darwin-x86_64" ;;
  darwin-*) HOST_TAG="darwin-x86_64" ;;
  linux-x86_64) HOST_TAG="linux-x86_64" ;;
esac

if [[ ! -x "$NDK_HOME_RESOLVED/toolchains/llvm/prebuilt/$HOST_TAG/bin/aarch64-linux-android23-clang" ]]; then
  echo "Android NDK clang not found under $NDK_HOME_RESOLVED/toolchains/llvm/prebuilt/$HOST_TAG/bin." >&2
  echo "Install a complete Android NDK or point ANDROID_NDK_HOME at the correct NDK directory." >&2
  exit 1
fi

mkdir -p "$JNI_LIBS_DIR"

export ANDROID_NDK_HOME="$NDK_HOME_RESOLVED"

cargo ndk \
  --manifest-path "$ROOT_DIR/Cargo.toml" \
  --target aarch64-linux-android \
  --target armv7-linux-androideabi \
  --target x86_64-linux-android \
  --platform 23 \
  --output-dir "$JNI_LIBS_DIR" \
  build --release --package rusted-mail-android

echo "Native libraries copied to $JNI_LIBS_DIR"
