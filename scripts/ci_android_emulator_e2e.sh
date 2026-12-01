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

# Unlock screen, suppress emulator launcher ANR popups, clear staging dir, and keep screen awake.
adb shell input keyevent 82 || true
adb shell svc power stayon true || true
adb shell settings put secure anr_show_background 0 || true
adb shell am force-stop com.google.android.apps.nexuslauncher || true
adb shell am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS || true
adb shell rm -rf /data/local/tmp/rustclash-e2e-screenshots || true
adb shell mkdir -p /data/local/tmp/rustclash-e2e-screenshots || true
adb logcat -c || true

TEST_EXIT=0
(
    cd "$ANDROID_DIR"
    ./gradlew --no-daemon :app:connectedDebugAndroidTest
) || TEST_EXIT=$?

echo "[emulator-e2e] Collecting screenshots, logcat, and memory diagnostics (test exit=$TEST_EXIT)..."
adb pull /data/local/tmp/rustclash-e2e-screenshots/. "$OUT_DIR/screenshots/" || true
if [[ -f "$OUT_DIR/screenshots/dumpsys-meminfo-live.txt" ]]; then
    mv "$OUT_DIR/screenshots/dumpsys-meminfo-live.txt" "$OUT_DIR/dumpsys-meminfo-live.txt"
fi

# Real Android PackageManager in-place upgrade smoke check (install -> cold launch -> install -r -> relaunch)
X86_64_APK="$(find "$ANDROID_DIR/app/build/outputs/apk/debug" -name '*x86_64*debug.apk' | head -n 1 || true)"
if [[ "$TEST_EXIT" -eq 0 && -n "$X86_64_APK" && -f "$X86_64_APK" ]]; then
    echo "[emulator-e2e] Running real in-place APK upgrade smoke check ($X86_64_APK)..."
    adb install -r -g "$X86_64_APK"
    adb shell am start -W -S -n "${PKG}/io.github.rustclashlabs.rustclash.MainActivity"
    sleep 2
    adb install -r -g "$X86_64_APK"
    sleep 1
    adb shell am start -W -S -n "${PKG}/io.github.rustclashlabs.rustclash.MainActivity"
    sleep 2
    APP_PID="$(adb shell pidof "$PKG" | tr -d '\r' || true)"
    if [[ -z "$APP_PID" ]]; then
        echo "[emulator-e2e] ERROR: App process not running after in-place upgrade!" >&2
        TEST_EXIT=1
    else
        echo "[emulator-e2e] In-place upgrade succeeded; app alive (pid=$APP_PID)."
    fi
fi

adb logcat -d -v threadtime > "$OUT_DIR/logcat-full.txt" || true
adb logcat -b crash -d -v threadtime > "$OUT_DIR/logcat-crash.txt" || true
adb shell ip addr show > "$OUT_DIR/ip-addr.txt" 2>&1 || true

# Verify 16 KB ELF LOAD segment alignment on native libraries (Android 15+ Play Store requirement).
if command -v readelf >/dev/null 2>&1; then
    echo "[emulator-e2e] Verifying 16 KB (0x4000) ELF LOAD segment alignment on libproxy_ffi.so..."
    for so_file in \
        "$ANDROID_DIR/app/src/main/jniLibs/arm64-v8a/libproxy_ffi.so" \
        "$ANDROID_DIR/app/src/main/jniLibs/x86_64/libproxy_ffi.so"; do
        if [[ -f "$so_file" ]]; then
            if ! readelf -lW "$so_file" | python3 -c '
import sys
bad = []
loads = 0
for line in sys.stdin:
    parts = line.split()
    if parts and parts[0] == "LOAD":
        loads += 1
        align = int(parts[-1], 0)
        if align < 16384:
            bad.append(line.strip())
if loads == 0:
    print("ERROR: no ELF LOAD segments found", file=sys.stderr)
    sys.exit(1)
if bad:
    for b in bad:
        print(b, file=sys.stderr)
    sys.exit(1)
'; then
                echo "[emulator-e2e] ERROR: $so_file failed 16 KB LOAD alignment check!" >&2
                TEST_EXIT=1
            else
                echo "[emulator-e2e] OK: $(basename "$(dirname "$so_file")")/$(basename "$so_file") LOAD alignment >= 16 KB."
            fi
        fi
    done
fi

# Run strict logcat & StrictMode audit gate (crashes, ANRs, SELinux denials, dead-thread Handlers, StrictMode leaks).
AUDIT_EXIT=0
python3 "$REPO_ROOT/scripts/audit_android_e2e_logcat.py" "$OUT_DIR" --package "$PKG" || AUDIT_EXIT=$?
if [[ "$AUDIT_EXIT" -ne 0 ]]; then
    TEST_EXIT=1
fi

ls -lh "$OUT_DIR" "$OUT_DIR/screenshots" || true

if [[ -d "$ANDROID_DIR/app/build/reports/androidTests/connected" ]]; then
    cp -r "$ANDROID_DIR/app/build/reports/androidTests/connected" "$OUT_DIR/androidTests-report"
fi

exit "$TEST_EXIT"
