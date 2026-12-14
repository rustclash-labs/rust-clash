# Remaining Issues, Honest `NOT TESTED` Boundaries & External Blockers (`v0.5.21`)

In accordance with our strict zero-fabrication policy, this document records every item blocked by external credentials or **`NOT TESTED`** on live physical/interactive OS environments, along with exact technical boundaries and user verification steps.

---

## 1. Real-OS Live TUN/VPN Acceptance Boundaries (`NOT TESTED`)

Simulated packet channels and unit/fault-injection mocks do **not** replace real operating-system network stack acceptance. As of **`v0.5.21`** (`versionCode = 50`, `smoltcp 0.14.0`):
- **Linux (`x86_64`)** real kernel `/dev/net/tun` + policy routing + `SO_MARK` anti-loop is **TESTED & PASSED** end-to-end inside isolated `ip netns` namespaces in PR/Push CI ([`ci_linux_netns_tun_test.sh`](../scripts/ci_linux_netns_tun_test.sh) / [`linux_netns_tun_e2e.rs`](../crates/proxy-core/tests/linux_netns_tun_e2e.rs)).
- **Android (`arm64-v8a` / `x86_64`)** real `VpnService` / kernel `tun0` networking is **TESTED & PASSED** both in automated GitHub Actions KVM Emulator E2E (`12/12` instrumented tests in [`android-emulator-e2e.yml`](../.github/workflows/android-emulator-e2e.yml), PR #64, verifying real UID-2000 `tun0` DNS/TCP/HTTP traffic across Doze, Wi-Fi, Airplane mode & rollback) and on a physical `HONOR BVL-AN00` handset (`v0.5.20 (49)` `13.4h` continuous soak, `2.62 GB`, `3,616/3,616` `PROXY` `0%` failures, `63.59–84.91 MB RssAnon`, `37/37` wake resyncs, `0` crashes).

The following live OS environments and comparative hardware benchmarks remain **`NOT TESTED`**:

1. **Windows 10/11 Live Wintun Networking — `NOT TESTED`**
   - **Why**: GitHub Actions `windows-latest` runners communicate over a single live WinRM management NIC without Linux-style `ip netns` isolation; mutating live default split routes (`0.0.0.0/1`, `128.0.0.0/1`) or interface DNS on the runner risks severing the CI orchestrator connection, and interactive UAC elevation prompts require a desktop session.
   - **What Was Verified**: In [`ci.yml`](../.github/workflows/ci.yml), official signed `wintun.dll` v0.14.1 SHA-256 `--self-test` & dynamic symbol loading, `DNS_SETTING_IPV6` / `DNS_SETTING_NAMESERVER` Win32 constant alignment, transactional IPv4+IPv6 DNS backup/restore, and 6 deterministic DNS fault-injection rollback unit tests ([`windows.rs`](../crates/proxy-core/src/platform/tun/windows.rs)); in [`release.yml`](../.github/workflows/release.yml), standalone `.zip` and Tauri NSIS `-setup.exe` / `.msi` installer packaging.
2. **macOS 13+ Live `utun` / `NEPacketTunnelProvider` Networking — `NOT TESTED`**
   - **Why**: Headless `macos-latest` CI runners lack an isolated network namespace mechanism and lack Apple's restricted `packet-tunnel-provider` code-signing entitlement.
   - **What Was Verified**: In [`ci.yml`](../.github/workflows/ci.yml), `xcrun --sdk macosx swiftc -typecheck` on [`PacketTunnelProvider.swift`](../platforms/macos-ne/PacketTunnelProvider.swift), Darwin 4-byte `AF_INET`/`AF_INET6` framing tests, and 10 rounds of 8-thread concurrent `stopTunnel` vs packet/status callback UAF torture + `0 Hz` `Condvar` wakeup E2E ([`ffi_bridge_e2e.rs`](../crates/proxy-ffi/tests/ffi_bridge_e2e.rs)); in [`release.yml`](../.github/workflows/release.yml), `arm64` + `x86_64` CLI `.tar.gz` and Tauri `.dmg` packaging.
3. **Linux `aarch64` Native Runner CI & Physical Linux Desktop GUI (Wayland/X11) — `NOT TESTED`**
   - **Why**: Automated CI and release workflows execute on headless `x86_64` `ubuntu-latest` runners without native `aarch64-unknown-linux-gnu` runners or interactive Wayland/X11 desktop sessions, although the Rust codebase uses portable target abstractions and passes `tauri-app --features desktop` clippy/tests on `x86_64`.
4. **Android Samsung S23 8-Hour Comparative Battery & Concurrency Benchmark — `NOT TESTED` (Pending Physical Device Execution)**
   - **Why**: While single-device real-handset reliability (`13.4h` continuous soak on `HONOR BVL-AN00` with `0%` proxy failure and `63.59–84.91 MB RssAnon`, plus `~1.1%/h` 5G deep-Doze total drain on `v0.5.0`–`v0.5.2`) and `12/12` KVM Emulator E2E are verified, controlled head-to-head comparative battery and 300-connection stress trials (`RustClash v0.5.21` vs `Mihomo` vs `sing-box` vs `No VPN`) require executing the standardized Samsung S23 protocol on physical hardware.

Step-by-step manual acceptance checklists and the ready-to-execute Samsung S23 comparative matrix are provided in [`USER_ACCEPTANCE_TESTS.md`](./USER_ACCEPTANCE_TESTS.md).

---

## 2. External Signing & Credential Blockers (`BLOCKED`)

### 2.1 macOS System Extension (`NEPacketTunnelProvider`) Distribution Signing
- **Status**: **BLOCKED (External Paid Apple Developer ID + Restricted Entitlement Required)**
- **Details**: macOS `sysextd` / `nesessionmanager` refuses to load any `.systemextension` unless signed with a paid Apple Developer ID certificate and an Apple-approved provisioning profile containing `com.apple.developer.networking.networkextension` (`packet-tunnel-provider`). Without Apple credentials, users on macOS can run the built-in Darwin `PF_SYSTEM` `utun` backend ([`macos.rs`](../crates/proxy-core/src/platform/tun/macos.rs)) via privileged helper (`sudo ./rust-clash elevated-tun-helper --config ...`).

### 2.2 Windows Authenticode Application Binary Signing
- **Status**: **BLOCKED (External Authenticode Certificate Required)**
- **Details**: Release archives bundle the **official WireGuard LLC EV-signed `wintun.dll` v0.14.1** (satisfying Windows kernel driver signing under Secure Boot), while `rust-clash.exe` and the `.msi` / `-setup.exe` installers themselves are unsigned unless an Authenticode certificate is configured, triggering a standard SmartScreen confirmation on first run.

### 2.3 Google Play Console Distribution Account
- **Status**: **BLOCKED (External Google Play Developer Account Required for Store Listing)**
- **Details**: GitHub Releases sign `arm64-v8a`, `x86_64`, and `universal` APKs (`v1+v2+v3` verified via `apksigner`) plus `.aab` bundles (`io.github.rustclashlabs.rustclash`, `versionCode = 50`, `versionName = "0.5.21"`) with the persistent project release keystore (`ANDROID_KEYSTORE_*`) for seamless in-place APK upgrades (`adb install -r`), whereas publishing on Google Play requires an external Google Play Console developer account and Play App Signing enrollment.

---

## 3. Architectural & Performance Trade-Offs (Non-Blocking)

1. **Userspace `smoltcp 0.14.0` L3 TUN vs Kernel Bypass / GSO**:
   - `rust-clash` processes TUN packets through its pure-Rust memory-safe `smoltcp 0.14.0` L3 stack ([`VirtualTunHandle`](../crates/proxy-core/src/inbound/tun.rs): `MTU 1500`, `TUN_TCP_SOCKET_BUF_SIZE = 64 KiB × 2` on desktop / `32 KiB × 2` on mobile, byte-bounded per-flow stream queues, `TUN_PACKET_QUEUE_CAPACITY = 4096`, and mobile outbound `TCP_KEEPIDLE = 180s` in [`socket_protect.rs`](../crates/proxy-core/src/platform/socket_protect.rs)) rather than C/C++ `lwIP` or unsafe raw kernel splices. As documented in [`PERFORMANCE_BENCHMARK.md`](./PERFORMANCE_BENCHMARK.md) and [`benchmarks_latest.json`](./benchmarks_latest.json), L3 `smoltcp` TUN throughput (`1,930.2 ± 337.4 Mbps` 1-stream, `2,621.6 ± 142.7 Mbps` 4-stream in the committed baseline) is lower than `64 KiB` SOCKS5 loopback streams due to `1,500 B` IP packet segmentation, IPv4/TCP checksum verification, and TCP window ACK pacing, while saturating gigabit broadband/2.5GbE/5G links at `~9.5 MiB` idle and `~24.3 MiB` peak desktop RSS.
2. **Protocol Scope & Fail-Closed Compatibility (`v0.5.21`)**:
   - `v0.5.21` natively supports in 100% pure Rust: **VLESS v0 + `REALITY` + `xtls-rprx-vision` (`XUDP` UDP) + Post-Quantum `mlkem768x25519plus` (`0-RTT`/`1-RTT`, TCP & WebSocket)**, **VMess AEAD (`auto` / `aes-128-gcm` / `chacha20-poly1305` / `none` / `zero`, `TCP` & `WS+TLS` + UDP)**, **Hysteria2 (`QUIC` + Salamander obfs + `mport` port hopping + fragmented UDP)**, **TUIC v5 (`0-RTT` + `native` / `quic` UDP)**, **Trojan (`TCP+TLS` & `WS+TLS` + UDP)**, **AnyTLS v2 (TLS 1.3 mux + UoT v2 UDP)**, **Shadowsocks AEAD & Shadowsocks-2022 (`SIP022` TCP+UDP)**, **SOCKS5 (`RFC 1928/1929` TCP + UDP + TLS)**, and **HTTP/HTTPS `CONNECT`**.
   - Legacy or non-stream protocols (`ssr`, `snell`, `wireguard`, `grpc` transport) and external `mrs`/`file` rule-providers are intentionally out of scope. Rather than silently rewriting routing intent, [`config/sanitize.rs`](../crates/proxy-core/src/config/sanitize.rs) handles incompatibilities **fail-closed**: proxy groups emptied after removing unsupported nodes become `["REJECT"]` (no silent cross-region backfill from unrelated nodes), affected rules rewrite to `REJECT`, every adjustment is surfaced in `CompatibilityReport` (persisted as warning badges in Android & WebUI), opt-in **Strict Compatibility Mode (`strict_compat`)** rejects degraded subscriptions outright, and 2-phase `Prepare -> Activate -> Commit` transactions ([`profile/transaction.rs`](../crates/proxy-core/src/profile/transaction.rs)) roll back cleanly on any failure.
