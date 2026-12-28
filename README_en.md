<div align="center">

<img src="crates/tauri-app/icons/128x128@2x.png" alt="RustClash" width="88">

# RustClash

A stable, low-power, lightweight pure-Rust proxy core and userspace TUN client for Android and Desktop. Transparent, observable, open-source, and ad-free.

[简体中文](README.md) · **English**

[![Release](https://img.shields.io/github/v/release/rustclash-labs/rust-clash?style=flat-square&label=release&color=10b981)](https://github.com/rustclash-labs/rust-clash/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/rustclash-labs/rust-clash/ci.yml?style=flat-square&label=ci)](https://github.com/rustclash-labs/rust-clash/actions/workflows/ci.yml)
[![Android E2E](https://img.shields.io/github/actions/workflow/status/rustclash-labs/rust-clash/android-emulator-e2e.yml?style=flat-square&label=android%20e2e)](https://github.com/rustclash-labs/rust-clash/actions/workflows/android-emulator-e2e.yml)
[![Pure Rust](https://img.shields.io/badge/core-Pure%20Rust-f59e0b?style=flat-square)](crates/proxy-core)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-38bdf8?style=flat-square)](LICENSE-MIT)

[Download](#download) · [Features](#features) · [Usage](#usage) · [Build from source](#build-from-source) · [Docs](#status--docs)

</div>

> [!TIP]
> **Verified `v0.5.21` Highlights**:
> - **Real Android 13.4h Soak Verified** (HONOR BVL-AN00): `63.6–84.9 MB` private `RssAnon` (full JVM + Jetpack Compose + Rust `.so`), `2.62 GB` traffic, `3,616 / 3,616` `PROXY` connections with **0% failures**, `37 / 37` post-sleep wake resyncs, and **zero crashes** — alongside `~10–25 MiB` RSS on the desktop pure-Rust binary (`0%` idle CPU).
> - **Fail-Closed Subscription Compatibility & Atomic Updates**: No silent cross-region group backfill — emptied groups fail closed to `["REJECT"]` with a structured `CompatibilityReport`, opt-in strict mode (`strict_compat`), and 2-phase `Prepare → Activate → Commit` atomic rollback.
> - **Automated GitHub Actions KVM Android Emulator E2E**: 12/12 instrumented tests continuously verify real UID-2000 `tun0` DNS/TCP/HTTP traffic across Doze sleep/wake, Wi-Fi loss/restore, Airplane mode, per-app split tunneling, and failed subscription refresh rollbacks.

<p align="center">
  <img alt="RustClash Android Light UI Showcase — Exit City Landmark Skylines, Live Telemetry & One-Handed Controls" src="docs/images/android-light-showcase.png" width="94%">
</p>

<details>
<summary>More screenshots (Android 5-Screen Light Overview · Desktop Console · Security Audit · Timing Waterfall · AI Matrix · MCP)</summary>
<br>
<p align="center">
  <img src="docs/images/android-light-overview.png" alt="Android Light UI 5-Screen Overview (Home, Nodes, Rules, Profiles, Settings)" width="100%" />
  <br><strong>Native Android Jetpack Compose Light UI</strong> — Exit city landmark skylines, live throughput &amp; latency telemetry, smart routing rules, profiles, and appearance controls.
</p>
<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/images/dashboard-overview.png" alt="Desktop and Web Console Overview" />
      <br><strong>Desktop &amp; Embedded Web Console</strong> — Real-time kernel telemetry and OS takeover controls across Windows, macOS, and Linux.
    </td>
    <td width="50%" valign="top">
      <img src="docs/images/config-security-audit.png" alt="Config Security Audit" />
      <br><strong>Config Security Audit</strong> — Static linter catching MITM risks, DNS leaks, and shadowed rules.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/images/timing-waterfall.png" alt="Timing Waterfall" />
      <br><strong>Timing Waterfall</strong> — Breaks latency into <code>DNS → Tunnel → TLS → HTTP TTFB</code> plus UDP check.
    </td>
    <td width="50%" valign="top">
      <img src="docs/images/ai-endpoint-matrix.png" alt="AI Endpoint Matrix" />
      <br><strong>AI &amp; Dev Readiness Matrix</strong> — 1-click stage-isolated probe across common AI and API endpoints.
    </td>
  </tr>
  <tr>
    <td colspan="2" valign="top">
      <img src="docs/images/mcp-integration.png" alt="MCP Integration" />
      <br><strong>Privacy-First MCP Studio</strong> — Ready-to-copy <code>MCP</code> config and credential-redacted YAML view.
    </td>
  </tr>
</table>
</details>

## Features

- **Stable, low-power 100% pure-Rust core & `smoltcp 0.14` userspace TUN** — zero Go or C/C++ proxy sidecars, event-driven `0 Hz` idle wakeups, and mobile battery/memory tuning (`32 KiB` per-flow mobile TUN socket buffers, `TCP_KEEPIDLE = 180s` outbound keepalive cutting idle cellular/Wi-Fi radio wakeups by 4×, and `PowerManager.isPowerSaveMode` wired directly into engine low-power mode). Desktop pure-Rust CLI/core runs at `~10–25 MiB` RSS (`0%` idle CPU); full Android app (JVM + Jetpack Compose + Rust `.so`) holds `63.6–84.9 MB` private `RssAnon` across multi-hour soaks.
- **One core across Android, Windows, macOS, and Linux** — native Jetpack Compose Android app, Tauri 2 desktop app, headless CLI, and embedded Web UI.
- **Mainstream outbound protocols** — 100% pure-Rust **VLESS** (`REALITY` + `xtls-rprx-vision` and Post-Quantum `mlkem768x25519plus` 0-RTT/1-RTT), **VMess AEAD**, **Hysteria2** (with Salamander obfuscation & port hopping), **TUIC v5**, **Trojan**, **AnyTLS v2**, **NaiveProxy** (`HTTPS / HTTP/2`, `QUIC / HTTP/3`, and `HTTP/1.1` with Variant1 bidirectional padding, UoT v1/v2, custom CA & ECH), **Shadowsocks (AEAD / 2022)**, and **SOCKS5 / HTTP(S)**.
- **Fail-closed subscription compatibility & 2-phase atomic updates** — every import/refresh returns a structured `CompatibilityReport` (skipped protocols, emptied groups, pruned `mrs`/`file` rule-providers, downgraded `relay`/`smart` groups). Emptied groups fail closed to `["REJECT"]` with zero silent cross-region backfill, opt-in **Strict Compatibility Mode (`strict_compat`)** rejects degraded configs outright, and `Prepare → Activate → Commit` transactions roll back automatically on any validation or activation failure.
- **Multi-transport Split-DNS** — `Fake-IP` and Real-IP modes over `UDP`, `TCP`, `DoT`, and multiplexed `HTTP/2 DoH` with hedged failover and `Smart CN` routing.
- **Glass-box diagnostics & `Clippy for Clash` security audit** — plain-language Site Connectivity Doctor, `DNS → Tunnel → TLS → HTTP TTFB` waterfall probes, real UDP relay verification, static security linter (`0–100` score), and zero-battery passive network health monitoring.
- **Credential-redacted `MCP` server** — lets Claude Code, Gemini CLI, and Cursor inspect routing and connectivity without exposing node secrets.
- **Platform touches** — Android Quick Settings tile, per-app VPN, Android Keystore AES-256-GCM hardware-wrapped vault key, post-sleep underlying network resync, and fast Wi-Fi/5G handoff; desktop system tray and OS keychain storage.

## Download

Get the latest build from [`v0.5.24` Latest Release](https://github.com/rustclash-labs/rust-clash/releases/latest) (all artifacts ship with `SHA256SUMS.txt`).

| Platform | Maturity | Packages | Notes |
| --- | --- | --- | --- |
| **Android 8.0+** | `Verified (Real Handset + KVM Emulator E2E)` | `arm64-v8a` and `universal` `.apk` | Most phones use `arm64-v8a`. Signed with the persistent project release key (supports in-place upgrades); verified via 13.4h real-handset soak and 12/12 KVM Emulator E2E. |
| **Linux** | CLI/Daemon (`tun`): `Verified (CI Kernel NetNS TUN E2E)`<br>Desktop GUI: `Experimental (Physical Desktop GUI Untested)` | `.deb`, `.rpm`, and CLI `.tar.gz` (`x64`) | Embedded Web UI included in both desktop and CLI builds. Real kernel `/dev/net/tun` E2E runs in isolated `ip netns` CI; physical Wayland/X11 desktop GUI is untested. |
| **Windows 10+** | `Experimental (Live Wintun TUN Untested, Unsigned Installer)` | `.exe` installer, `.msi`, or CLI `.zip` (`x64`) | Includes officially WireGuard-signed `wintun.dll`; installer is unsigned. Live Wintun TUN internet traffic awaits physical host verification (see [Platform Matrix](docs/PLATFORM_SUPPORT.md)). |
| **macOS 13+** | `Experimental (Live utun/NE Untested, Unsigned Installer)` | `.dmg` and CLI `.tar.gz` (`Apple Silicon` & `Intel`) | Unsigned `.dmg` (right-click Open on first launch). Live `utun` / NetworkExtension traffic awaits physical Mac verification (see [Platform Matrix](docs/PLATFORM_SUPPORT.md)). |

## Usage

**Run from CLI or try the local Demo Sandbox** (no external servers required):

```bash
rust-clash run                  # Normal mode (web console on 127.0.0.1:9090)
rust-clash run --demo           # Local loopback sandbox (VLESS+PQ, AnyTLS v2, SS-2022)
rust-clash audit -c config.yaml # Static security & Split-DNS leak check
rust-clash probe --matrix       # Stage-by-stage timing waterfall & UDP check
```

**Connect AI coding agents via `MCP`** (`Claude Code` / `Gemini CLI` / `Cursor`):

```json
{
  "mcpServers": {
    "rust-clash": {
      "command": "rust-clash",
      "args": ["mcp"]
    }
  }
}
```

## Build from source

Requires [Rust](https://rustup.rs/) (stable) and [Node.js](https://nodejs.org/) 22+.

```bash
cd ui && npm ci && npm run build && cd ..
cargo build --locked --release -p proxy-cli                     # Headless CLI + Web UI
cargo build --locked --release -p tauri-app --features desktop  # Desktop client
./scripts/build_android.sh                                      # Android APK & AAB
```

| Platform | Extra prerequisites |
| --- | --- |
| **Android** | JDK 17+, Android SDK (`API 35+`), and Android NDK (`27.2.12479018`). |
| **Windows** | MSVC Build Tools, NASM (for `aws-lc-sys`), and WebView2 Runtime (preinstalled on Windows 11). |
| **macOS** | Xcode Command Line Tools. |
| **Linux** | WebKitGTK 4.1 & GTK 3 development headers (only required for `tauri-app`). |

## Status & Docs

- **Protocol scope & fail-closed compatibility**: Mainstream Clash / Mihomo protocols are implemented natively in pure Rust; legacy or non-proxy-stream protocols (such as `SSR`, `Snell`, `WireGuard`, and `gRPC` transport) and external `mrs`/`file` rule-providers are not built in. During mixed-subscription import or refresh, RustClash emits a structured `CompatibilityReport` and handles degradations **fail-closed**: proxy groups emptied after pruning unsupported nodes become `["REJECT"]` (never silently backfilled with unrelated cross-region proxies), rule targets referencing skipped items rewrite to `REJECT`, and profile cards retain persistent compatibility warning badges. Users who prefer zero silent degradation can enable opt-in **Strict Compatibility Mode (`strict_compat`)** to reject incompatible subscriptions outright. All profile updates use 2-phase `Prepare → Activate → Commit` atomic transactions so failures preserve the active working configuration.
- **Documentation**: [Platform & TUN Support](docs/PLATFORM_SUPPORT.md) · [Android Architecture](docs/ANDROID_IMPLEMENTATION.md) · [Test Report](docs/TEST_REPORT.md) · [UAT & Battery Matrix](docs/USER_ACCEPTANCE_TESTS.md) · [Benchmarks](docs/PERFORMANCE_BENCHMARK.md) · [Known Limits](docs/REMAINING_ISSUES.md) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Development & AI Authorship

[![AI Authored](https://img.shields.io/badge/AI--Authored-Gemini%20Argon%20%C2%B7%20Carbon%20%C2%B7%20Neon%20%7C%20GPT%20Reviewed-8b5cf6?style=flat-square)](#development--ai-authorship)

> [!NOTE]
> **Full AI-Authored & AI-Reviewed Disclosure**: Every line of code in this repository — the pure-Rust proxy kernel, `smoltcp` userspace TUN stack, Tauri 2 desktop client, React Web UI, and native Android Jetpack Compose app — was **written end-to-end by Gemini Argon, Gemini Carbon, and Gemini Neon, with GPT participating in code review** (humans provide product direction and real-device acceptance feedback). RustClash is currently **Pre-1.0** and has not undergone an independent third-party cryptographic security audit; verified vs untested platform boundaries are documented transparently in [Test Report](docs/TEST_REPORT.md) and [Known Limits](docs/REMAINING_ISSUES.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE). Third-party notices (including bundled `wintun.dll` on Windows) are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
