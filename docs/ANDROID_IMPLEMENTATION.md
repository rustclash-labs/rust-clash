# Native Android VPN Implementation (`crates/proxy-ffi` + `android/`, `v0.5.21`)

Android is implemented as a 100% native Jetpack Compose Material 3 client in `rust-clash`, combining an embedded pure-Rust packet & protocol engine (`libproxy_ffi.so`, `smoltcp 0.14.0`) with a Kotlin `VpnService` foreground service, Quick Settings `TileService`, strict RAII `OwnedFd` descriptor ownership, hardware-backed Android Keystore encryption, Per-App split tunneling, screen-off & `PowerManager.isPowerSaveMode` low-power integration, `ConnectivityManager` session recovery with post-sleep wake resync, fail-closed subscription compatibility with 2-phase atomic updates, and in-memory JNI control calls (zero localhost HTTP polling required on mobile).

> [!IMPORTANT]
> **Honest Test & Verification Status (`v0.5.21`, `versionCode = 50`)**:
> - **Automated CI (`ci.yml`) — `PASS`**: Rust NDK cross-compilation (`arm64-v8a` + `x86_64`), JNI/FFI `SOCK_SEQPACKET` RAII zero-FD-leak & network-handoff E2E tests ([`ffi_bridge_e2e.rs`](../crates/proxy-ffi/tests/ffi_bridge_e2e.rs)), Kotlin JUnit/Robolectric unit tests ([`VpnConfigAndLifecycleTest.kt`](../android/app/src/test/java/io/github/rustclashlabs/rustclash/VpnConfigAndLifecycleTest.kt), [`DebugLogManagerTest.kt`](../android/app/src/test/java/io/github/rustclashlabs/rustclash/DebugLogManagerTest.kt), [`RustClashUiScreenshotTest.kt`](../android/app/src/test/java/io/github/rustclashlabs/rustclash/RustClashUiScreenshotTest.kt)), Android Lint (`lintDebug`), and persistent-keystore signed release split/universal `.apk` (`v1+v2+v3` `apksigner`) + `.aab` packaging.
> - **Automated KVM Android Emulator E2E ([`android-emulator-e2e.yml`](../.github/workflows/android-emulator-e2e.yml), PR #64) — `PASS` (`12/12`)**: Runs on GitHub Actions KVM runners (API 34 default; API 33–35 matrix) verifying real shell `UID 2000` `tun0` DNS/TCP/HTTP traffic (`Uid2000TunProbe`), DemoCluster node switches, Doze + screen wake resync, Wi-Fi loss/restore, Airplane mode, per-app blocklist, 2-phase subscription refresh rollbacks & `strict_compat` rejection, real `adb install -r` in-place upgrade, 16 KB ELF alignment, and strict logcat/StrictMode audit ([`audit_android_e2e_logcat.py`](../scripts/audit_android_e2e_logcat.py)).
> - **Physical Handset Soak (`HONOR BVL-AN00` / MagicOS, Android 17 API 37 `arm64-v8a`) — `PASS`**: Continuous `13.4h` soak on `v0.5.20 (49)` (`2.62 GB` traffic, `3,616/3,616` `PROXY` `0%` failures, `63.59–84.91 MB` private `RssAnon`, `37/37` post-sleep wake resyncs, `7.58h` push sockets surviving `23` wake resyncs, `3.36h` Feishu QUIC call, `0` crashes), plus prior `9.77h` soak (`~1.1%/h` 5G deep-Doze total device drain, `41–42 ms` Wi-Fi ↔ 5G handoff).
> - **Pending Physical Benchmark**: Controlled 8-hour comparative battery & 300-connection stress testing (RustClash vs Mihomo vs sing-box vs No VPN) on a dedicated Samsung S23 is ready to run in [`USER_ACCEPTANCE_TESTS.md`](./USER_ACCEPTANCE_TESTS.md).

---

## 1. End-to-End Architecture

```mermaid
flowchart LR
    Apps["Android User Apps\n(TCP / UDP / QUIC / DNS)"] --> KernelTun["Android Kernel tun0\n(Builder.establish().detachFd())"]
    KernelTun <-->|"RAII OwnedFd + Wakeup Pipe\n(0 Hz Idle + Liveness Watch)"| FfiPump["crates/proxy-ffi\nandroid_jni.rs + fd_bridge.rs"]
    FfiPump <--> Smoltcp["proxy-core smoltcp 0.14.0\n32 KiB Mobile TCP + UDP + :53 Hijack"]
    Smoltcp --> Router["FastRuleIndex + Fake-IP\n(198.18.0.0/15)"]
    Router --> Outbound["VLESS+PQ / VMess / Hy2 / TUIC v5 / Trojan / AnyTLS v2 / SS-2022"]
    Outbound -->|"JNI callback before connect()\n(Mobile TCP_KEEPIDLE=180s)"| Protect["RustClashVpnService.protectSocket(fd)"]
    Protect --> PhysNet["Physical Wi-Fi / Cellular\nEgress Socket"]
```

### Key Source Files
- **Rust JNI Lifecycle, Low-Power, Strict-Compat Import & Direct In-Memory Control**: [`crates/proxy-ffi/src/android_jni.rs`](../crates/proxy-ffi/src/android_jni.rs)
- **Event-Driven `OwnedFd` + Self-Pipe Packet Bridge & `rx_thread` Liveness**: [`crates/proxy-ffi/src/fd_bridge.rs`](../crates/proxy-ffi/src/fd_bridge.rs)
- **Fail-Closed Config Sanitizer & 2-Phase Profile Transactions**: [`crates/proxy-core/src/config/sanitize.rs`](../crates/proxy-core/src/config/sanitize.rs) & [`crates/proxy-core/src/profile/transaction.rs`](../crates/proxy-core/src/profile/transaction.rs)
- **Android Foreground `VpnService` (Wake Resync, Power Save & Dead-TUN Self-Heal)**: [`RustClashVpnService.kt`](../android/app/src/main/java/io/github/rustclashlabs/rustclash/vpn/RustClashVpnService.kt)
- **Quick Settings VPN Tile (`TileService`)**: [`RustClashTileService.kt`](../android/app/src/main/java/io/github/rustclashlabs/rustclash/vpn/RustClashTileService.kt)
- **Session Config, `UnderlyingNetworkTracker` & Passive Network Health**: [`VpnSessionConfig.kt`](../android/app/src/main/java/io/github/rustclashlabs/rustclash/vpn/VpnSessionConfig.kt)
- **Diagnostic Telemetry & Anomaly Gate**: [`DebugLogManager.kt`](../android/app/src/main/java/io/github/rustclashlabs/rustclash/vpn/DebugLogManager.kt)
- **Per-App VPN Policy & Lockdown Conflict Detector**: [`PerAppVpnPolicy.kt`](../android/app/src/main/java/io/github/rustclashlabs/rustclash/vpn/PerAppVpnPolicy.kt)
- **Hardware-Backed Keystore Vault (`AES/GCM/NoPadding`)**: [`AndroidKeystoreVault.kt`](../android/app/src/main/java/io/github/rustclashlabs/rustclash/security/AndroidKeystoreVault.kt)
- **Jetpack Compose Material 3 Host & ViewModel**: [`MainActivity.kt`](../android/app/src/main/java/io/github/rustclashlabs/rustclash/MainActivity.kt) & [`RustClashViewModel.kt`](../android/app/src/main/java/io/github/rustclashlabs/rustclash/ui/RustClashViewModel.kt)

---

## 2. Critical Lifecycle, Power & Reliability Guarantees

### 2.1 RAII `OwnedFd` Ownership, In-Process Stop Fallback & TUN Liveness Self-Heal
- **Single-Owner Handoff (`detachFd()` -> `OwnedFd`)**:
  - In [`RustClashVpnService.kt`](../android/app/src/main/java/io/github/rustclashlabs/rustclash/vpn/RustClashVpnService.kt), `pendingPfd = builder.establish()` is guarded inside a `sessionLock`-synchronized `try / catch / finally` block. Before `detachFd()` runs, `finally` guarantees `pendingPfd.close()` if any exception occurs; the instant `pendingPfd.detachFd()` transfers ownership, `pendingPfd` is cleared to `null` so Kotlin can never double-close the descriptor.
  - In [`android_jni.rs`](../crates/proxy-ffi/src/android_jni.rs), `nativeStartVpn` wraps `tun_fd >= 0` into `std::os::fd::OwnedFd` as its **very first operation** — before JNI string extraction, `JavaVM` lookup, YAML validation, `ProxyEngine` startup, or `UnixPacketFdBridge` spawn.
  - Every early error return (null/invalid JNI strings, malformed YAML, missing `VirtualTunHandle`, thread spawn failure), duplicate `nativeStartVpn` replacement, `onRevoke()`, and `onDestroy()` deterministically drops both the primary `OwnedFd` and the `try_clone()` writer `OwnedFd`, clearing `global_socket_protector()` and shutting down any partial `ProxyEngine`.
- **Android 12–15 Background Stop Fallback**: Tracks `liveServiceInstance` via `AtomicReference<WeakReference<RustClashVpnService>?>` so Quick Settings Tile and background disconnects invoke an in-process stop directly when Android blocks background `startService(ACTION_STOP_VPN)` (avoiding `Context.stopService()` silent no-ops while `system_server` holds `BIND_VPN_SERVICE`).
- **TUN `rx_thread` Liveness & Bounded Self-Heal**: [`fd_bridge.rs`](../crates/proxy-ffi/src/fd_bridge.rs) tracks `is_rx_alive` and `last_rx_error`, surfaced through `android_status_json_core` (`tunAlive`, `tunLastError`, `txWriteDrops`, `protectFailures`). If `tunAlive` ever drops unexpectedly while screen-on and non-Doze, `RustClashVpnService` performs a bounded self-heal (at most `1` recovery per `5 min`).
- **Kernel Open-File-Description Proof**: [`ffi_bridge_e2e.rs`](../crates/proxy-ffi/tests/ffi_bridge_e2e.rs) uses `socketpair(AF_UNIX, SOCK_SEQPACKET)` + `fstat` `(st_dev, st_ino)` + peer `POLLHUP` / `EOF` checks to prove in the OS kernel that neither `rx_fd` nor `dup`'d `tx_fd` leaks across invalid YAML, port conflicts, duplicate starts, failed duplicate starts, or `onRevoke`.

### 2.2 Zero-Loop Socket Protection & Mobile Power / Memory Tuning (`v0.5.21`)
- **Fail-Closed `VpnService.protect(fd)`**: Every outbound socket in `proxy-core` (including Happy Eyeballs dual-stack dialers and DoH/DoT resolvers) invokes `global_socket_protector()` after `socket()` creation and before `connect()` / `send_to()`, delegating via JNI to `RustClashVpnService.protectSocket(fd)`. If `protect(fd)` returns `false`, connection establishment fails closed immediately rather than looping into `tun0`.
- **Mobile Outbound Keepalive (`TCP_KEEPIDLE = 180s`)**: [`socket_protect.rs`](../crates/proxy-core/src/platform/socket_protect.rs) configures `180s` idle / `30s` interval on mobile (`android`/`ios`) instead of desktop `45s` / `15s`, cutting cellular RRC and Wi-Fi radio wakeups on idle long-lived push sockets by `4×`.
- **Mobile `smoltcp 0.14.0` Memory Profile**: [`inbound/tun.rs`](../crates/proxy-core/src/inbound/tun.rs) sizes `TUN_TCP_SOCKET_BUF_SIZE = 32 KiB` on mobile (`64 KiB` on desktop) because `smoltcp` only terminates the `< 0.5 ms` RTT local `tun0` hop — halving per-flow RX/TX ring RAM while maintaining `> 500 Mbps/stream`, alongside exact-length uplink slices, byte-bounded per-flow stream queues, O(1) half-open flow tracking, throttled idle sweeps, and relaxed `120s` local `smoltcp` keepalive.

### 2.3 Wi-Fi ↔ Cellular Network Switching, Post-Sleep Wake Resync & Battery Saver Mode
- **Shared Network Callback Looper**: `ConnectivityManager.NetworkCallback` runs on a process-wide shared `HandlerThread` (`rc-net-cb`) with `WeakReference<RustClashVpnService>` + generation guards so in-flight `ConnectivityService` Binder messages never hit a dead Looper thread during VPN stop or `onDestroy`.
- **Signal-Noise Filtering**: [`UnderlyingNetworkTracker`](../android/app/src/main/java/io/github/rustclashlabs/rustclash/vpn/VpnSessionConfig.kt) tracks `(networkHandle, transportMask, interfaceName)` so routine RSSI/bandwidth updates are ignored, stale `onLost` callbacks for superseded networks are dropped, and real transitions invoke `setUnderlyingNetworks(...)` + `NativeBridge.nativeNotifyNetworkChange()` (which resets UDP NAT, evicts stale pooled TLS sessions, flushes DNS caches, and triggers debounced auto-group refresh when not in low-power mode).
- **Post-Sleep Wake Resync Invariant (`ACTION_SCREEN_ON`)**: On wake after prolonged sleep (`>= 3 min` monotonic `elapsedRealtime`, or when `activeHandle == 0`), `RustClashVpnService` executes `resyncUnderlyingNetworkAfterScreenWake(...)` **strictly before** unpausing `nativeSetLowPowerMode(...)`: pruning vanished physical handles, invoking `reportNetworkConnectivity(..., true)` on both physical and VPN networks, and pulsing `setUnderlyingNetworks(null) -> setUnderlyingNetworks([bestNet])` with Boolean-return verification and bounded `[1500ms, 4000ms]` backoff retry so OEM-frozen apps recover immediately (`NET_WAKE_SYNC`).
- **Unified Screen-Off & `PowerManager.isPowerSaveMode` Low-Power Mode**: `RustClashVpnService` listens to `ACTION_SCREEN_OFF`, `ACTION_SCREEN_ON`, and `PowerManager.ACTION_POWER_SAVE_MODE_CHANGED`, computing `computeEffectiveLowPowerMode(isScreenInteractive, isPowerSaveMode) = !isScreenInteractive || isPowerSaveMode`. Whenever the screen is off **or** Android Battery Saver is active, `nativeSetLowPowerMode(true)` suspends periodic `URLTest` / preconnect / auto-update radio wakeups at `0 Hz`.
- **Zero-Battery Passive Network Health**: Pure evaluator (`HEALTHY`, `CHECKING`, `DEGRADED_PROXY`, `NO_INTERNET`, `TUN_ERROR`) derived from 120s rolling connection counters with screen-off/Doze/OEM-freeze EPERM suppression, surfaced via a non-intrusive banner on `HomeScreen.kt`.

### 2.4 Diagnostics Hygiene & Anomaly-Shadowing Fix (`DebugLogManager`)
- [`DebugLogManager.kt`](../android/app/src/main/java/io/github/rustclashlabs/rustclash/vpn/DebugLogManager.kt) enforces 24h TTL on crash breadcrumbs, clears matching `last_jvm_crash.log` on acknowledgement, and skips dismissed/expired anomaly candidates across Steps 1–9 of `evaluateSliceAnomalies` so a dismissed notice can never permanently shadow a newly arriving real anomaly.
- Suppresses false diagnostic alarms from OEM screen-off UID-firewall blackouts (`15%` systemic DIRECT failure threshold + kernel `Operation not permitted` EPERM detection), exempts Android cached-process memory reclaims (`SIGNALED(9)` at `importance >= 400`) while still flagging foreground kills and genuine crashes (`SIGNALED(11)`, `NATIVE_CRASH`, `JVM_CRASH`, `ANR`), suppresses `TCP *:7` reachability probes, records `/proc/self/fd` open FD counts and `NET_WAKE_SYNC`/`NET_RESYNC_FAIL` markers, and caps displayed failed connections at 80 with an explicit truncation notice.

### 2.5 Fail-Closed Subscription Compatibility & 2-Phase Profile Transactions
- `nativeImportUnifiedWithStrictJson` and `nativeRefreshProfileWithStrictJson` enforce fail-closed sanitization ([`config/sanitize.rs`](../crates/proxy-core/src/config/sanitize.rs)): emptied proxy groups become `["REJECT"]` (no silent cross-region backfill), skipped rule targets rewrite to `REJECT`, `CompatibilityReport` counters persist on `ProfileMetadata` (surfaced in `ProfilesScreen.kt` and `NodesScreen.kt`), and opt-in `strict_compat` rejects degraded subscriptions outright.
- All profile mutations execute inside 2-phase `Prepare -> Activate -> Commit` transactions ([`profile/transaction.rs`](../crates/proxy-core/src/profile/transaction.rs)) with `<id>.yaml.bak` rollback so failed subscription refreshes never clobber the active on-disk configuration or interrupt the running `tun0` session.

### 2.6 Per-App VPN Policy, Lockdown Safeguard & Hardware Keystore
- `PerAppVpnPolicy.buildPlan()` supports `ALL_APPS`, `ALLOWLIST`, and `BLOCKLIST`, and automatically omits `selfPackageName` from `addDisallowedApplication` when Android's *"Block connections without VPN"* (`isLockdownEnabled`) is active so `VpnService.protect(fd)` sockets are not dropped by `netd`.
- Master vault keys are hardware-wrapped via Android Keystore (`AES/GCM/NoPadding`) and published on disk via SELinux-safe atomic `O_CREAT|O_EXCL` (`0600`, avoiding `link(2)` denials on `app_data_file`).

---

## 3. Reproducible Build, Split APKs, Persistent Signing, 16 KB Alignment & KVM E2E (`v0.5.21`)

```bash
# 1. Local development build (debug + JUnit + Android Lint):
./scripts/build_android.sh

# 2. Generate a persistent RSA-4096 PKCS12 release keystore once (outside Git) for GitHub Actions Secrets:
./scripts/generate_android_keystore.sh ~/.rust-clash-android-release.p12

# 3. Signed R8 Release Split APKs (arm64-v8a, x86_64, universal) + Play Store AAB + apksigner v1/v2/v3 verification:
ANDROID_BUILD_VARIANT=release \
  ANDROID_KEYSTORE_PATH=~/.rust-clash-android-release.p12 \
  ANDROID_KEYSTORE_PASSWORD="..." \
  ANDROID_KEY_ALIAS="rustclash" \
  ANDROID_KEY_PASSWORD="..." \
  ./scripts/build_android.sh

# 4. Run full Android KVM Emulator E2E suite (12 instrumented tests + upgrade + 16 KB ELF check + logcat audit):
./scripts/ci_android_emulator_e2e.sh
```

Builds embedded `ui/dist`, cross-compiles `libproxy_ffi.so` for `arm64-v8a` and `x86_64` via Android NDK `27.2.12479018` (with 16 KB `0x4000` ELF `LOAD` segment alignment verified for Android 15+), runs `./gradlew testDebugUnitTest lintDebug`, and produces signed `rust-clash-android-arm64-v8a.apk`, `rust-clash-android-x86_64.apk`, `rust-clash-android-universal.apk` (`versionName = "0.5.21"`, `versionCode = 50`, APK Signature Scheme v1/v2/v3) and `rust-clash-android-bundle.aab`.
