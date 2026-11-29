#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ANDROID_DIR="$REPO_ROOT/android"
OUT_DIR="${E2E_ARTIFACT_DIR:-$REPO_ROOT/android-emulator-artifacts}"
PKG="io.github.rustclashlabs.rustclash.debug"

mkdir -p "$OUT_DIR/screenshots"

echo "[emulator-e2e] Connected ADB devices:"
adb devices -l

echo "[emulator-e2e] Target emulator properties:"
echo "  SDK: $(adb shell getprop ro.build.version.sdk | tr -d '\r')"
echo "  Release: $(adb shell getprop ro.build.version.release | tr -d '\r')"
echo "  ABI: $(adb shell getprop ro.product.cpu.abi | tr -d '\r')"

# Unlock screen and keep emulator awake during instrumented tests.
adb shell input keyevent 82 || true
adb shell svc power stayon true || true
adb logcat -c || true

TEST_EXIT=0
(
    cd "$ANDROID_DIR"
    ./gradlew --no-daemon :app:connectedDebugAndroidTest
) || TEST_EXIT=$?

echo "[emulator-e2e] Collecting screenshots, logcat, and memory diagnostics (test exit=$TEST_EXIT)..."
adb pull "/sdcard/Android/data/${PKG}/files/e2e-screenshots/." "$OUT_DIR/screenshots/" 2>/dev/null || true
adb logcat -d -v threadtime > "$OUT_DIR/logcat-full.txt" || true
adb logcat -b crash -d -v threadtime > "$OUT_DIR/logcat-crash.txt" || true
adb shell dumpsys meminfo "$PKG" > "$OUT_DIR/dumpsys-meminfo.txt" 2>&1 || true
adb shell ip addr show > "$OUT_DIR/ip-addr.txt" 2>&1 || true

ls -lh "$OUT_DIR" "$OUT_DIR/screenshots" || true

if [[ -d "$ANDROID_DIR/app/build/reports/androidTests/connected" ]]; then
    cp -r "$ANDROID_DIR/app/build/reports/androidTests/connected" "$OUT_DIR/androidTests-report"
fi

exit "$TEST_EXIT"
