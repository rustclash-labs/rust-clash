<div align="center">

<img src="crates/tauri-app/icons/128x128@2x.png" alt="RustClash" width="88">

# RustClash

稳定、低功耗、轻量级的纯 Rust 跨平台代理内核与用户态 TUN 客户端（Android + 桌面端）。透明可观测、开源无广告。

**简体中文** · [English](README_en.md)

[![Release](https://img.shields.io/github/v/release/rustclash-labs/rust-clash?style=flat-square&label=release&color=10b981)](https://github.com/rustclash-labs/rust-clash/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/rustclash-labs/rust-clash/ci.yml?style=flat-square&label=ci)](https://github.com/rustclash-labs/rust-clash/actions/workflows/ci.yml)
[![Android E2E](https://img.shields.io/github/actions/workflow/status/rustclash-labs/rust-clash/android-emulator-e2e.yml?style=flat-square&label=android%20e2e)](https://github.com/rustclash-labs/rust-clash/actions/workflows/android-emulator-e2e.yml)
[![Pure Rust](https://img.shields.io/badge/core-Pure%20Rust-f59e0b?style=flat-square)](crates/proxy-core)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-38bdf8?style=flat-square)](LICENSE-MIT)

[下载](#下载) · [功能](#功能) · [使用](#使用) · [从源码构建](#从源码构建) · [文档](#状态与文档)

</div>

> [!TIP]
> **`v0.5.21` 实测与工程亮点**：
> - **Android 实机 13.4 小时连续长测验证**（HONOR BVL-AN00）：`63.6–84.9 MB` 私有 `RssAnon`（含完整 JVM + Jetpack Compose + Rust `.so`）、`2.62 GB` 流量、`3,616 / 3,616` 代理连接 **0% 失败**、`37 / 37` 休眠唤醒重同步、**零崩溃**；桌面端纯 Rust 内核常驻内存仅 `~10–25 MiB`（空闲 CPU `0%`）。
> - **Fail-Closed 订阅兼容性与原子更新**：不再静默跨区回填被清空的策略组（空组默认回落 `REJECT`），提供完整 `CompatibilityReport`、可选严格兼容模式（`strict_compat`）与 `Prepare → Activate → Commit` 两阶段原子事务回滚。
> - **GitHub Actions KVM Android 模拟器全自动 E2E**：12 项真机内核态测试持续校验真实 shell `UID 2000` 经过 `tun0` 的 DNS/TCP/HTTP 流量，覆盖 Doze 休眠唤醒、Wi-Fi 断网恢复、飞行模式、分应用代理与异常订阅回滚。

<p align="center">
  <img alt="RustClash Android 浅色模式主界面与节点列表预览（城市地标天际线 · 实时速率与延迟 · 右手单手主控）" src="docs/images/android-light-showcase.png" width="94%">
</p>

<details>
<summary>更多界面预览（Android 五页浅色全览 · 桌面端控制台 · 安全审计 · 全链路瀑布图 · AI 矩阵 · MCP）</summary>
<br>
<p align="center">
  <img src="docs/images/android-light-overview.png" alt="Android 浅色模式五页全览（首页 · 节点 · 规则 · 配置 · 设置）" width="100%" />
  <br><strong>Android 原生 Jetpack Compose 浅色全览</strong> — 城市地标天际线、实时速率波形、智能分流规则、订阅配置与浅/深色外观。
</p>
<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/images/dashboard-overview.png" alt="桌面端与 Web 控制台仪表盘" />
      <br><strong>桌面端与内嵌 Web 控制台</strong> — 跨 Windows / macOS / Linux 实时内核遥测与系统接管控制。
    </td>
    <td width="50%" valign="top">
      <img src="docs/images/config-security-audit.png" alt="配置安全静态审计" />
      <br><strong>配置安全静态审计</strong> — 自动检测证书跳过风险、DNS 抢先解析泄漏与规则遮蔽。
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/images/timing-waterfall.png" alt="全链路耗时瀑布图" />
      <br><strong>全链路耗时瀑布图</strong> — 拆解 <code>DNS → 隧道 → TLS → HTTP 首字节</code> 延迟并验证真实 UDP 转发。
    </td>
    <td width="50%" valign="top">
      <img src="docs/images/ai-endpoint-matrix.png" alt="AI 与开发接口矩阵" />
      <br><strong>AI 与开发者接口矩阵</strong> — 一键探测主流 AI / API 端点，精确定位阻塞阶段。
    </td>
  </tr>
  <tr>
    <td colspan="2" valign="top">
      <img src="docs/images/mcp-integration.png" alt="MCP 脱敏集成" />
      <br><strong>隐私脱敏 MCP 服务</strong> — 一键接入 AI 编程助手，自动擦除节点密钥与敏感元数据。
    </td>
  </tr>
</table>
</details>

## 功能

- **稳定、低功耗的 100% 纯 Rust 内核与 `smoltcp 0.14` 用户态 TUN**：无 Go / C 代理边车依赖；事件驱动 `0 Hz` 空闲唤醒，移动端针对续航深度调优（`32 KiB` 每流 TUN 缓冲、出站 `TCP_KEEPIDLE = 180s` 减少蜂窝/Wi-Fi 射频唤醒、`PowerManager.isPowerSaveMode` 省电模式直连内核低功耗态）。桌面端纯 Rust 进程常驻 `~10–25 MiB` RSS，Android 完整客户端（JVM + Compose UI + Rust `.so`）实机长测稳定在 `63.6–84.9 MB` 私有 `RssAnon`。
- **一套内核覆盖 Android、Windows、macOS 和 Linux**：原生 Jetpack Compose Android 客户端、Tauri 2 桌面客户端、无头 CLI 与内嵌 Web 控制台。
- **主流出站协议全覆盖**：100% 纯 Rust 原生支持 **VLESS**（含 `REALITY` + `xtls-rprx-vision` 与后量子 `mlkem768x25519plus` 0-RTT/1-RTT）、**VMess AEAD**、**Hysteria2**（含 Salamander 混淆与端口跳跃）、**TUIC v5**、**Trojan**、**AnyTLS v2**、**NaiveProxy**（`HTTPS / HTTP/2`、`QUIC / HTTP/3` 与 `HTTP/1.1`，支持 Variant1 双向填充、UoT v1/v2、自定义 CA 与 ECH）、**Shadowsocks（AEAD / 2022）** 与 **SOCKS5 / HTTP(S)**。
- **Fail-Closed 订阅兼容性与两阶段原子更新**：导入与刷新订阅均产出结构化 `CompatibilityReport`（记录被跳过协议、变空策略组、`mrs`/`file` 规则集裁剪与 `relay`/`smart` 降级）；变空策略组默认 fail-closed 为 `REJECT` 而绝不跨区回填；支持开启**严格兼容模式（`strict_compat`）**直接拒收降级订阅，并通过 `Prepare → Activate → Commit` 两阶段事务保证任何更新失败自动回滚不破坏在用配置。
- **多传输层国内外分流 DNS**：支持 `Fake-IP` 与真实 IP 模式，内置 `UDP`、`TCP`、`DoT` 与多路复用 `HTTP/2 DoH` 并发竞速及 `Smart CN` 一键分流。
- **白盒化网络诊断与配置安全审计（`Clippy for Clash`）**：内置“网站打不开”一键排障医生、`DNS → 隧道 → TLS → HTTP TTFB` 分段耗时瀑布图、真实 UDP 连通性校验、静态安全评分（`0–100`）与零耗电被动健康监测。
- **内置隐私脱敏 `MCP` 服务**：支持 Claude Code、Gemini CLI 与 Cursor 直接排查分流与代理异常，默认自动擦除节点密钥、UUID 与敏感元数据。
- **平台原生体验**：Android 支持快捷设置磁贴、分应用代理、Android Keystore AES-256-GCM 硬件包裹主密钥、休眠唤醒主动重同步与 Wi-Fi/5G 毫秒级平滑切换；桌面端支持系统托盘与系统密钥链加密存储。

## 下载

从 [`v0.5.24` 最新正式版](https://github.com/rustclash-labs/rust-clash/releases/latest) 获取对应平台安装包（所有构建产物均附带 `SHA256SUMS.txt` 校验文件）。

| 平台 | 验证成熟度 | 安装包 | 说明 |
| --- | --- | --- | --- |
| **Android 8.0 及以上** | `Verified (Real Handset + KVM Emulator E2E)` | `arm64-v8a` 与 `universal` 两种 `.apk` | 绝大多数手机选 `arm64-v8a`；使用项目持久化发布密钥签名（支持原地升级），已完成实机 13.4h 长测与 KVM 模拟器 12/12 真 `tun0` E2E。 |
| **Linux** | CLI/守护进程（`tun`）：`Verified (CI Kernel NetNS TUN E2E)`<br>桌面 GUI：`Experimental (Physical Desktop GUI Untested)` | `.deb`、`.rpm` 与 CLI `.tar.gz`（`x64`） | CLI 与桌面包均内嵌完整 Web 控制台；隔离内核 `ip netns` `/dev/net/tun` E2E 在 CI 持续验证，物理桌面 Wayland/X11 GUI 尚待实机验收。 |
| **Windows 10 及以上** | `Experimental (Live Wintun TUN Untested, Unsigned Installer)` | 安装版（`.exe` / `.msi`）或 CLI 便携包（`.zip`） | 内置官方 WireGuard 签名的 `wintun.dll`；主程序与安装包未签商业 Authenticode 证书，实机 Wintun TUN 流量尚待用户验收（见[平台矩阵](docs/PLATFORM_SUPPORT.md)）。 |
| **macOS 13 及以上** | `Experimental (Live utun/NE Untested, Unsigned Installer)` | `Apple Silicon` 与 `Intel` 两种 `.dmg` 及 CLI 包 | 未经 Apple 公证签名（首次打开请右键“打开”）；实机 `utun` / NetworkExtension 流量尚待验收（见[平台矩阵](docs/PLATFORM_SUPPORT.md)）。 |

## 使用

**命令行快速启动或本地免节点体验**：

```bash
rust-clash run                  # 正常启动（浏览器访问输出的控制面板链接）
rust-clash run --demo           # 本地回环演示沙盒（无需外部节点即可体验全功能）
rust-clash audit -c config.yaml # 静态安全与 DNS 泄漏风险审计
rust-clash probe --matrix       # 全链路分段延迟瀑布图与 UDP 探测
```

**接入 AI 编程助手（`Claude Code` / `Gemini CLI` / `Cursor`）**：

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

## 从源码构建

需要安装最新稳定版 [Rust](https://rustup.rs/)（通过 `rustup`）与 [Node.js](https://nodejs.org/) 22+。

```bash
cd ui && npm ci && npm run build && cd ..
cargo build --locked --release -p proxy-cli                     # 无头 CLI（内嵌 Web UI）
cargo build --locked --release -p tauri-app --features desktop  # 桌面端客户端
./scripts/build_android.sh                                      # Android APK 与 AAB
```

| 平台 | 额外编译依赖 |
| --- | --- |
| **Android** | JDK 17+、Android SDK（`API 35+`）与 Android NDK（`27.2.12479018`）。 |
| **Windows** | MSVC 生成工具、NASM（`aws-lc-sys` 编译依赖）与 WebView2 运行时（Windows 11 已自带）。 |
| **macOS** | Xcode Command Line Tools。 |
| **Linux** | WebKitGTK 4.1 与 GTK 3 开发头文件（仅构建 `tauri-app` 桌面端时需要）。 |

## 状态与文档

- **协议范围与 Fail-Closed 兼容策略**：已纯 Rust 内置上述全部主流 Clash / Mihomo 协议；历史遗留或非流式协议（如 `SSR`、`Snell`、`WireGuard` 及 `gRPC` 传输层）与 `mrs`/`file` 外部规则集暂未内置。导入或刷新混合订阅时，系统会生成完整的 `CompatibilityReport`：被移除不支持节点后**变空的策略组将 fail-closed 回落为 `REJECT`**（绝不静默跨区回填其他可用节点），引用失效目标的规则同样 fail-closed 改写为 `REJECT`，并在配置卡片上保留兼容告警徽章；需要零降级语义时可开启**严格兼容模式（`strict_compat`）**直接拒收含不兼容项的订阅。所有订阅切换与刷新均走 `Prepare → Activate → Commit` 两阶段原子事务，任何校验或激活失败自动回滚保留原配置。
- **延伸阅读**：[跨平台与 TUN 状态](docs/PLATFORM_SUPPORT.md) · [Android 架构说明](docs/ANDROID_IMPLEMENTATION.md) · [测试验证报告](docs/TEST_REPORT.md) · [实机验收与对比矩阵](docs/USER_ACCEPTANCE_TESTS.md) · [性能基准报告](docs/PERFORMANCE_BENCHMARK.md) · [已知边界与阻塞项](docs/REMAINING_ISSUES.md) · [安全策略](SECURITY.md) · [贡献指南](CONTRIBUTING.md)

## 开发说明与透明声明

[![AI Authored](https://img.shields.io/badge/AI%20%E7%BC%96%E5%86%99-Gemini%20Argon%20%C2%B7%20Carbon%20%C2%B7%20Neon%20%7C%20GPT%20%E5%AE%A1%E6%A0%B8-8b5cf6?style=flat-square)](#开发说明与透明声明)

> [!NOTE]
> **全量 AI 编写与透明声明**：本项目从底层纯 Rust 代理内核、用户态 `smoltcp` TUN 协议栈、Tauri 2 桌面端、React Web 控制台到 Android 原生 Jetpack Compose 客户端，**全部代码全程由 Gemini Argon、Gemini Carbon 与 Gemini Neon 编写，并由 GPT 参与代码审核**（人工负责需求方向、实机回归测试与验收把关）。当前处于 **Pre-1.0** 演进阶段，尚未经过独立第三方密码学安全审计；所有已验证与未验证的平台边界均如实记录于 [测试验证报告](docs/TEST_REPORT.md) 与 [已知边界与阻塞项](docs/REMAINING_ISSUES.md)。

## 许可证

采用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 双许可证发布；第三方开源组件声明（含 Windows 版随附的 `wintun.dll`）详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
