#!/usr/bin/env bash
# Build Custroll Android Release APK (R8 minified + resource-shrunk)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_DIR="$SCRIPT_DIR/android-app"
OUT_DIR="$SCRIPT_DIR/dist"

export ANDROID_HOME="${ANDROID_HOME:-/opt/android-sdk}"
export ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-$ANDROID_HOME}"
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$PATH"

GRADLE_CMD="gradle"
if ! command -v gradle >/dev/null 2>&1; then
    FOUND_GRADLE="$(find /opt -maxdepth 4 -name gradle -type f -executable 2>/dev/null | head -n 1 || true)"
    if [ -n "$FOUND_GRADLE" ]; then
        GRADLE_CMD="$FOUND_GRADLE"
    else
        echo "Error: gradle not found. Install Gradle 8.7 (or run Option 6 in setup.sh)."
        exit 1
    fi
fi

if [ -z "${KEYSTORE_FILE:-}" ] || [ ! -f "${KEYSTORE_FILE:-}" ] || [ -z "${KEYSTORE_PASSWORD:-}" ] || [ -z "${KEY_ALIAS:-}" ] || [ -z "${KEY_PASSWORD:-}" ]; then
    echo "Error: Android release signing requires KEYSTORE_FILE, KEYSTORE_PASSWORD, KEY_ALIAS, and KEY_PASSWORD."
    echo "Refusing to fall back to the debug keystore for a release build."
    exit 1
fi

GRADLE_ARGS=("testDebugUnitTest" "assembleRelease")
if [ -n "${CUSTROLL_SERVER_URL:-}" ]; then
    GRADLE_ARGS+=("-PcustrollServerUrl=${CUSTROLL_SERVER_URL}")
fi
if [ -n "${CUSTROLL_GITHUB_REPO:-}" ]; then
    GRADLE_ARGS+=("-PcustrollGithubRepo=${CUSTROLL_GITHUB_REPO}")
fi

echo "Building Custroll Android APK in $ANDROID_DIR..."
cd "$ANDROID_DIR"
"$GRADLE_CMD" "${GRADLE_ARGS[@]}"

mkdir -p "$OUT_DIR"
cp "$ANDROID_DIR/app/build/outputs/apk/release/app-release.apk" "$OUT_DIR/custroll.apk"
ls -lh "$OUT_DIR/custroll.apk"
echo "Built: $OUT_DIR/custroll.apk"
