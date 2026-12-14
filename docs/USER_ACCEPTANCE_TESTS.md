# User Acceptance Test (UAT) Runbook — Windows, macOS, Linux & Android (`v0.5.21`)

This guide provides step-by-step, non-destructive verification procedures for testing `rust-clash` (`v0.5.21`, Android `versionCode = 50`) on real physical machines and mobile devices, records real-handset soak evidence, and defines the ready-to-execute Samsung S23 comparative battery & concurrency matrix.

---

## 1. Linux Desktop / Server (`x86_64` / `aarch64`)

### 1.1 Unprivileged Real User Mode + System Proxy
1. Start `rust-clash` (or launch the `RustClash` `.deb`/`.rpm` desktop app):
   ```bash
   ./rust-clash
   ```
2. Open `http://127.0.0.1:9090` in your browser.
3. Verify the **Welcome to RustClash — Clean Starter Profile Active** onboarding card appears (`Real User Mode`).
4. Navigate to **Profiles & PQ Studio**, enter a profile name, paste an `https://...` Clash subscription URL (or `ss://` / `vless://` / `anytls://` share links), and click **Fetch & Activate**.
5. Verify the structured `CompatibilityReport` (any emptied proxy groups fail closed to `REJECT`, optional **Strict Compatibility Mode (`strict_compat`)** rejects degraded subscriptions cleanly) and click **Test Group Latency** under **Proxies & Groups**.
6. Verify proxy forwarding via `curl`:
   ```bash
   curl -x http://127.0.0.1:7890 https://api.ipify.org
   curl --socks5-hostname 127.0.0.1:7890 https://cloudflare.com/cdn-cgi/trace
   ```
7. On **Overview**, toggle **OS System Proxy** -> `Enabled`, verify desktop browser traffic appears under **Active Connections**, then toggle **OS System Proxy** -> `Disabled` and confirm GNOME/KDE proxy settings return to their prior state.

### 1.2 Linux System TUN Mode (`CAP_NET_ADMIN`)
1. Grant minimal `CAP_NET_ADMIN` capability (avoids full root):
   ```bash
   sudo setcap cap_net_admin+ep ./rust-clash
   ./rust-clash
   ```
2. On **Overview**, click **Enable OS TUN**.
3. Verify policy routing without host `main` default-route destruction:
   ```bash
   ip addr show Clash
   ip rule show | grep 202
   ```
4. Confirm ordinary unproxied CLI tools (`curl https://cloudflare.com/cdn-cgi/trace`) traverse the `Clash` TUN interface and appear in **Active Connections** with restored Fake-IP hostnames (`198.18.x.x -> cloudflare.com`).
5. Press `Ctrl+C` (or click **Disable OS TUN**) and verify `ip addr show Clash` is gone and `ip rule show` has zero leftover rules.

---

## 2. Windows 10 / 11 (`x86_64`)

### 2.1 Installation & System Proxy Mode (Standard User — No Admin Required)
1. Install `RustClash_0.5.21_x64-setup.exe` (or extract `rust-clash-cli-windows-x86_64.zip`, which includes `rust-clash.exe`, signed `wintun.dll`, and `wintun-LICENSE.txt` in the same folder).
2. Launch **RustClash**. Verify the system tray icon appears in the Windows taskbar notification area.
3. Import your subscription or node URI in **Profiles**. Verify the structured **CompatibilityReport** displays imported count, skipped duplicates, grouped unsupported protocols, emptied groups (`REJECT` fail-closed), and pruned rule-providers (if any).
4. Right-click the tray icon -> **Toggle OS System Proxy** (or click the **Master Toggle** in **Overview**). Confirm the 3-layer status strip shows `Core Engine: Running`, `System Proxy / TUN: SysProxy`, and `Internet Connectivity: Normal` (after probe), while preserving your selected routing mode (`Rule` / `Global` / `Direct`) without silent mode mutation.
5. Open `Settings -> Network & internet -> Proxy` and confirm `127.0.0.1:7890` is active. Browse to `https://ipleak.net` in Edge/Chrome and confirm proxy egress.
6. Quit **RustClash** from the tray menu and confirm Windows Proxy automatically reverts to **Off** (or your previous corporate proxy).

### 2.2 Windows Wintun System TUN Mode (Administrator)
1. Close any running instance, then right-click **RustClash** -> **Run as administrator** (accept the UAC prompt).
2. On **Overview -> Advanced Network & System**, verify `TUN Privilege / Driver Hint` disappears (`driver_loaded: true`, `privilege_ok: true`) and enable **TUN**.
3. Open PowerShell and inspect the Wintun adapter and split routes:
   ```powershell
   Get-NetAdapter -Name "Clash"
   Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -in @("0.0.0.0/1", "128.0.0.0/1") }
   ```
4. Verify non-proxy-aware apps (e.g., `curl.exe https://api.ipify.org`, `nslookup example.com`) resolve Fake-IPs via `198.19.255.254` and tunnel cleanly without routing loops.
5. Switch between Wi-Fi and Ethernet (or toggle Wi-Fi off/on) and verify connectivity resumes automatically.
6. Disable **TUN** (or exit the app) and verify the `Clash` adapter and `0.0.0.0/1` + `128.0.0.0/1` routes are cleanly removed.

---

## 3. macOS 13+ (Apple Silicon `arm64` & Intel `x86_64`)

### 3.1 Desktop App & `networksetup` System Proxy (Standard User)
1. Open `RustClash_0.5.21_aarch64.dmg` (or `x86_64.dmg`) and drag **RustClash.app** to `/Applications`.
2. If Gatekeeper prompts for an unsigned developer build, run `xattr -cr /Applications/RustClash.app` once and open **RustClash**.
3. Import a profile in **Profiles**, then enable **OS System Proxy** on **Overview**.
4. Verify macOS proxy state:
   ```bash
   scutil --proxy
   ```
5. Disable **OS System Proxy** (or Quit from the macOS menu-bar tray icon) and confirm `scutil --proxy` restores `HTTPEnable : 0` / `SOCKSEnable : 0`.

### 3.2 macOS Native `utun` System TUN Mode
1. Run the CLI (or app binary) with `sudo`:
   ```bash
   sudo /Applications/RustClash.app/Contents/MacOS/rust-clash-desktop
   ```
2. Enable **TUN** in **Overview -> Advanced Network & System**.
3. Verify the `utunX` interface, `0/1` + `128.0/1` split routes, and `198.19.255.254` DNS configuration:
   ```bash
   ifconfig | grep -A 4 utun
   netstat -rn -f inet | grep -E "0/1|128.0/1"
   scutil --dns | head -n 30
   ```
4. Verify Safari, `curl https://api.ipify.org`, and UDP DNS queries traverse `rust-clash`.
5. Close the lid briefly (sleep/wake) and verify DNS & tunnel traffic recover cleanly.
6. Disable TUN or press `Ctrl+C` and confirm `scutil --dns` and `netstat -rn` return to their exact pre-TUN baseline.

---

## 4. Android 8.0–17 (`arm64-v8a` Physical Device / `x86_64` KVM Emulator)

> **Verification Status Note (`v0.5.21`)**: Automated CI verifies `libproxy_ffi.so` cross-compilation (`arm64-v8a`, `x86_64`), JUnit/Robolectric unit tests, Android Lint, persistent keystore APK v1/v2/v3 signing, **and 12/12 real KVM Android Emulator E2E tests** ([`android-emulator-e2e.yml`](../.github/workflows/android-emulator-e2e.yml): real UID-2000 `tun0` DNS/TCP/HTTP traffic, Doze/wake, Wi-Fi, Airplane mode, per-app blocklist, subscription rollback & 16 KB ELF alignment). Real-handset soak evidence is logged in **4.1**, and the controlled Samsung S23 comparative battery & concurrency matrix is ready in **4.2**.

1. Install or upgrade `rust-clash-android-arm64-v8a.apk` (package `io.github.rustclashlabs.rustclash`, `versionCode >= 50`):
   ```bash
   adb install -r rust-clash-android-arm64-v8a.apk
   ```
2. Launch **RustClash**.
3. **Import Encrypted Profile, Fail-Closed `CompatibilityReport` & Strict Mode**:
   - Tap **配置 (Profiles) -> 导入/订阅**, paste your Clash YAML, `ss://` / `vless://` / `vmess://` / `trojan://` / `hy2://` / `tuic://` / `anytls://` URI, or `https://` subscription URL, and submit (secrets stored in the Rust `SecretVault` whose 32-byte master key is hardware-wrapped via Android Keystore AES-256-GCM).
   - Verify the **导入结果 / 兼容报告** clearly lists imported nodes, skipped duplicates, unsupported protocols (e.g., `WireGuard` / `Snell` / `SSR`), emptied proxy groups failing closed to `REJECT` (never silently backfilled with unrelated nodes), and pruned rule-providers.
   - Optionally toggle **严格兼容模式 (`strict_compat`)** on a mixed unsupported subscription and confirm it is rejected cleanly while preserving the active working profile (2-phase `Prepare -> Activate -> Commit` rollback).
4. **Connect & Consent**:
   - Tap the hero connect button on **首页 (Home)** and approve the Android system *Connection request* dialog.
   - Verify the Android VPN key icon + foreground notification appear, passive network health settles to `HEALTHY`, and switching to `全局直连 (Direct)` explicitly displays `已连接（全局直连） · 当前为 Direct 模式 · 流量不经过代理节点`.
5. **Site Connectivity Doctor (`诊断连接问题`)**:
   - Tap **诊断连接问题** on **首页** (or open **规则 -> 网站排障**), enter `chatgpt.com` or `bilibili.com`, and tap **一键实测诊断**.
   - Verify plain-language route flow (`Rule → ...`), per-stage checks (`DNS` / `代理节点建连` / `TLS` / `HTTP`), and actionable suggestions render accurately.
6. **Per-App Split Tunneling**:
   - Open **设置 (Settings) -> 分应用代理**, choose **Allowlist** or **Blocklist**, select a browser app, save, and reconnect VPN. Verify included vs bypassed apps show expected egress IPs and `RustClash` never blocks its own `VpnService.protect(fd)` sockets under Android Lockdown.
7. **Wi-Fi ↔ Cellular Handoff, Battery Saver (`isPowerSaveMode`) & Doze Recovery**:
   - Toggle Wi-Fi off so Android switches to 5G/LTE, then toggle Wi-Fi back on. Confirm `RustClashVpnService` transitions cleanly without socket loops.
   - Enable Android system **Battery Saver (省电模式)** and confirm low-power mode engages (`nativeSetLowPowerMode(true)`, `0 Hz` background probes) while active user traffic continues uninterrupted; lock screen for `>= 3 min`, wake screen, and verify instant `NET_WAKE_SYNC` resumption.

---

### 4.1 Physical Handset Real-Device Log Evidence (`HONOR BVL-AN00`, Android 17 API 37 `arm64-v8a`)

#### Latest `v0.5.20 (49)` Continuous 13.4-Hour Real-Device Soak
| Telemetry Metric | Observed Real-Device Result (`HONOR BVL-AN00`, `v0.5.20 (49)`) | Notes |
| :--- | :--- | :--- |
| **Continuous Tunnel Uptime** | **`13.4h`** | Uninterrupted daily-driver session (screen-on + overnight Doze) |
| **Total Tunnel Traffic** | **`2.62 GB`** | Mixed web, messaging, video, and real-time voice/video traffic |
| **`PROXY` Connection Success Rate** | **`3,616 / 3,616` (`0%` failure)** | Zero proxy dial/relay failures across entire 13.4h window |
| **Private Memory (`RssAnon`)** | **`63.59–84.91 MB`** | Full Android app (JVM + Jetpack Compose + Rust `libproxy_ffi.so`); bounded, zero leak slope |
| **Post-Sleep Wake Resyncs (`NET_WAKE_SYNC`)** | **`37 / 37` succeeded** | Lossless `setUnderlyingNetworks` pulse + `reportNetworkConnectivity` on every prolonged sleep wake |
| **Long-Lived Push Socket Survival** | **`7.58h`** continuous across **`23` wake resyncs** | Persistent messaging/push channels survived sleep/wake cycles cleanly |
| **Real-Time UDP/QUIC Stability** | **`3.36h`** continuous Feishu QUIC call | Sustained bidirectional UDP/QUIC media without drop or NAT corruption |
| **Crashes / ANRs / Fatal Faults** | **`0`** | Zero JVM crashes, zero native signals, zero ANRs |

#### Prior Baseline Milestones (`v0.5.0`–`v0.5.2`, `HONOR BVL-AN00`)
- [x] **In-Place APK Upgrade**: Verified `v0.5.0 -> v0.5.1 -> v0.5.2` (`versionCode 29 -> 30 -> 31`) and subsequent upgrades (`-> 49`) in place (`killDueToPackageUpdate`) without uninstalling; preserved single launcher icon (`io.github.rustclashlabs.rustclash`), Keystore-encrypted profiles, and routing rules.
- [x] **Wi-Fi ↔ 5G Roaming**: Verified repeated Wi-Fi ↔ 5G transitions (`recoveryGapMs = 41–42 ms`) across dual-stack IPv6 cellular and IPv4-only Wi-Fi without stuck sockets, `protectFailures` (`0`), or DNS cache poisoning.
- [x] **Deep-Doze Battery & Long-Running Stability**: Verified `9.77h` (`35,176s`) session (`840.8 MB` + `2.12 GB`, `63.6–86.1 MB RssAnon`, `~1.1%/h` 5G deep-Doze total device drain across `109 min` `doze=true` window).
- [x] **Redacted Diagnostics & YAML Export**: Verified multi-slice Debug Diagnostic Report bundles via Share Sheet / SAF with zero raw passwords, UUIDs, server IPs, or subscription tokens.

---

### 4.2 Samsung S23 8-Hour Battery & Concurrency Comparative Test Matrix (Ready to Execute)

Compare **`RustClash (v0.5.21)`** vs **`Mihomo (Clash Meta for Android)`** vs **`sing-box (SFA)`** vs **`No VPN (Baseline)`** on the same **Samsung Galaxy S23** under controlled conditions:
- **Controlled Environment**: Same proxy server & outbound node (e.g. `Shadowsocks-2022` or `VLESS+REALITY`), same Wi-Fi AP / 5G SIM, fixed screen brightness (for S3), Do Not Disturb enabled, battery charged to `100%` before each run, and **unplugged from USB** during every power measurement (use Wireless Debugging / `adb tcpip 5555` over Wi-Fi so USB charging never contaminates `batterystats`).
- **Package Names**:
  - `RustClash`: `io.github.rustclashlabs.rustclash`
  - `Mihomo` (CMFA): `com.github.metacubex.clash.meta` *(adjust if using another package ID)*
  - `sing-box` (SFA): `io.nekohasekai.sfa`

#### Test Matrix

| ID | Scenario | Duration / Load | Competitors | Primary Metrics to Record | Target / Pass Criteria |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **S1** | **Wi-Fi 8h Screen-Off Standby** | `8h` overnight on Wi-Fi (Mobile Data off, screen locked) | `RustClash` · `Mihomo` · `sing-box` · `No VPN` | Total battery `%` drop, per-UID `batterystats` estimated mAh, `wakeup_alarms`, partial wakelocks, start/end `RssAnon` & `TOTAL PSS` | `RustClash` standby delta within `<= 0.2%/h` of `No VPN`; `0` runaway alarms; flat `RssAnon` |
| **S2** | **5G 8h Screen-Off Standby** | `8h` overnight on 5G (Wi-Fi off, fixed desk spot, screen locked) | `RustClash` · `Mihomo` · `sing-box` · `No VPN` | Total battery `%` drop, per-UID mAh, `Mobile radio active` time (validates mobile `TCP_KEEPIDLE = 180s`), `wakeup_alarms` | Lower or equal mobile radio wakeups & battery drain vs Go cores; instant wake resumption |
| **S3** | **1h Continuous Video Streaming** | `60 min` continuous 1080p60/4K YouTube/Bilibili via proxy (`50%` brightness, Wi-Fi) | `RustClash` · `Mihomo` · `sing-box` · `No VPN` | Battery `%` drop, per-UID CPU time & mAh, peak `RssAnon` / `TOTAL PSS`, rebuffer/stall count, battery temperature `°C` | `0` playback stalls, lower peak memory than Go cores, comparable or lower battery & thermal delta |
| **S4** | **300 Concurrent Idle TCP Connections** | Hold `300` established idle TCP flows through `tun0` for `15 min`, then close all | `RustClash` · `Mihomo` · `sing-box` | `VmRSS` / `RssAnon` / `TOTAL PSS` before, during (300 active), and `2 min` after close; open FD count (`/proc/<pid>/fd`) | Validates mobile `32 KiB` `smoltcp` buffers & byte-bounded queues; RSS returns near baseline after close (`0` FD leaks) |
| **S5** | **50× Rapid Wi-Fi ↔ 5G Switches** | `50` cycles (`svc wifi disable` -> wait `10s` -> HTTP probe -> `svc wifi enable` -> wait `10s` -> HTTP probe) | `RustClash` · `Mihomo` · `sing-box` | Probe success rate (`X/100`), median/P95 recovery latency, `protectFailures`, crash/ANR count, post-loop `RssAnon` & FD count | `100%` post-switch recovery (`0` wedged sockets, `0` `protectFailures`, `0` crashes) |
| **S6** | **72h Continuous Real-World Soak** | `72h` uninterrupted daily use (mixed Wi-Fi/5G, overnight Doze, Battery Saver toggles, app switches) | `RustClash` *(primary)* vs `Mihomo` / `sing-box` *(optional)* | Hourly `RssAnon` slope, total traffic, `PROXY` fail rate, `NET_WAKE_SYNC` count, push socket continuity, crash/ANR count | `0` crashes/ANRs, bounded flat `RssAnon` (no monotonic drift), `0%` silent blackhole hangs |

#### Exact `adb` Commands (Copy-Paste Ready)

```bash
# ==============================================================================
# 0. Setup Wireless ADB (disconnect USB cable right after `adb connect`!)
# ==============================================================================
adb tcpip 5555
PHONE_IP="$(adb shell ip route | awk '/wlan0/ {for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -n1)"
adb connect "${PHONE_IP}:5555"
# Unplug USB cable now so charging does NOT skew battery measurements!
adb -s "${PHONE_IP}:5555" shell dumpsys battery | grep -E "AC powered|USB powered|level|temperature"

# Set target package for current run:
#   RustClash: io.github.rustclashlabs.rustclash
#   Mihomo:    com.github.metacubex.clash.meta
#   sing-box:  io.nekohasekai.sfa
PKG="io.github.rustclashlabs.rustclash"
RUN_TAG="s1_wifi_8h_rustclash_$(date +%Y%m%d_%H%M)"
mkdir -p "s23_bench/${RUN_TAG}"

# ==============================================================================
# 1. Pre-Scenario Baseline Snapshot & BatteryStats Reset (Run BEFORE S1/S2/S3/S6)
# ==============================================================================
adb shell dumpsys batterystats --reset
adb shell dumpsys battery > "s23_bench/${RUN_TAG}/battery_before.txt"
adb shell dumpsys meminfo "$PKG" > "s23_bench/${RUN_TAG}/meminfo_before.txt"
PID="$(adb shell pidof "$PKG" | tr -d '\r')"
adb shell "grep -E '^(VmRSS|RssAnon|RssFile|Threads|FDSize):' /proc/${PID}/status" \
  > "s23_bench/${RUN_TAG}/proc_before.txt"
echo "Baseline captured (PID=${PID}). Lock screen / begin scenario now."

# ==============================================================================
# 2. Post-Scenario Telemetry Capture (Run IMMEDIATELY AFTER S1/S2/S3/S4/S5/S6)
# ==============================================================================
adb shell dumpsys battery > "s23_bench/${RUN_TAG}/battery_after.txt"
adb shell dumpsys batterystats --charged > "s23_bench/${RUN_TAG}/batterystats_charged_full.txt"
adb shell dumpsys batterystats "$PKG" > "s23_bench/${RUN_TAG}/batterystats_pkg.txt"
adb shell dumpsys meminfo "$PKG" > "s23_bench/${RUN_TAG}/meminfo_after.txt"
adb shell dumpsys deviceidle > "s23_bench/${RUN_TAG}/deviceidle.txt"
adb shell "dumpsys alarm | grep -i -E '${PKG}|rustclash|clash|sing'" \
  > "s23_bench/${RUN_TAG}/alarms.txt" || true
PID="$(adb shell pidof "$PKG" | tr -d '\r')"
adb shell "grep -E '^(VmRSS|RssAnon|RssFile|Threads|FDSize):' /proc/${PID}/status" \
  > "s23_bench/${RUN_TAG}/proc_after.txt"
adb logcat -b crash -d > "s23_bench/${RUN_TAG}/logcat_crash.txt"

# Quick summary printout:
echo "=== Battery Level & Temp (Before -> After) ==="
grep -E "level:|temperature:" "s23_bench/${RUN_TAG}/battery_before.txt" "s23_bench/${RUN_TAG}/battery_after.txt"
echo "=== Memory (RssAnon / TOTAL PSS) ==="
grep -E "TOTAL PSS:|Native Heap|Dalvik Heap" "s23_bench/${RUN_TAG}/meminfo_before.txt" "s23_bench/${RUN_TAG}/meminfo_after.txt"
cat "s23_bench/${RUN_TAG}/proc_before.txt" "s23_bench/${RUN_TAG}/proc_after.txt"
echo "=== Per-UID Battery Estimate & Wakeups ==="
grep -E "Estimated power use|Uid |Mobile radio active|Wake lock|Wakeup alarm|Foreground" \
  "s23_bench/${RUN_TAG}/batterystats_pkg.txt" | head -n 40
```

#### Automated Helper Commands for S4 (300 Idle TCP Connections) & S5 (50× Wi-Fi ↔ 5G Switches)

```bash
# ==============================================================================
# S4: Open 300 concurrent idle TCP connections from the phone (e.g. via Termux
#     python3 on the S23) through tun0 to a controlled echo/sink host, hold 15m,
#     capture meminfo/proc_status at t=0, t=5m, t=15m, and t+2m after close:
# ==============================================================================
# Run on the S23 (Termux) against your own test TCP listener <HOST>:<PORT>:
python3 -c '
import socket, time
socks = [socket.create_connection(("YOUR_TEST_HOST", 443), timeout=10) for _ in range(300)]
print(f"Opened {len(socks)} idle TCP flows; holding 900s...")
time.sleep(900)
for s in socks:
    s.close()
print("Closed all 300 flows.")
'
# Meanwhile from host PC, sample memory during & after S4:
for stage in active_1m active_15m post_close_2m; do
  echo "Press Enter to capture ${stage}..."; read -r _
  adb shell dumpsys meminfo "$PKG" > "s23_bench/s4_${PKG}_${stage}_meminfo.txt"
  PID="$(adb shell pidof "$PKG" | tr -d '\r')"
  adb shell "grep -E '^(VmRSS|RssAnon|Threads|FDSize):' /proc/${PID}/status" \
    | tee "s23_bench/s4_${PKG}_${stage}_proc.txt"
done

# ==============================================================================
# S5: 50x Wi-Fi <-> 5G Handoff Stress Loop (run over USB ADB with 5G SIM active)
# ==============================================================================
PASS=0
FAIL=0
for i in $(seq 1 50); do
  adb shell svc wifi disable
  sleep 10
  if adb shell curl -fsS --max-time 8 https://cp.cloudflare.com/generate_204 -o /dev/null; then
    PASS=$((PASS + 1))
  else
    FAIL=$((FAIL + 1)); echo "[cycle ${i}] 5G probe FAILED"
  fi
  adb shell svc wifi enable
  sleep 10
  if adb shell curl -fsS --max-time 8 https://cp.cloudflare.com/generate_204 -o /dev/null; then
    PASS=$((PASS + 1))
  else
    FAIL=$((FAIL + 1)); echo "[cycle ${i}] Wi-Fi probe FAILED"
  fi
  echo "[cycle ${i}/50] cumulative pass=${PASS} fail=${FAIL}"
done
adb shell dumpsys meminfo "$PKG" > "s23_bench/s5_${PKG}_post_meminfo.txt"
```
