# Performance Benchmark Report (`v0.5.21` Live Release + Historical `v0.2.0` Comparative Baseline)

This report documents:
1. **Fresh Live `v0.5.21` Release Measurements (`2026-12-14`, `smoltcp 0.14.0`, `rustc 1.100.0`)** — 6-round offline measurements of `rust-clash v0.5.21` across Mixed SOCKS5 (`TCP` + `UDP ASSOCIATE` + `redir-host` DNS), local **Fake-IP DNS** (`198.18.0.1/15`), and the full userspace **L3 `smoltcp 0.14.0` TUN** data path (`rust-clash bench-tun`, `MTU 1500`).
2. **Code- & Unit-Test-Verified `v0.5.21` TUN Memory & Power Budget Reductions** — clearly distinguished from runtime measurements.
3. **Real-Handset Android Soak Evidence (`HONOR BVL-AN00`, `v0.5.20 (49)`)** and the pending **Samsung Galaxy S23** comparative mobile matrix.
4. **Historical `v0.2.0` Multi-Round 3-Engine Comparative Baseline (`2026-11-09`)** — unmodified 6-round balanced Latin-square dataset comparing `rust-clash v0.2.0` against cryptographic-hash-pinned `MetaCubeX/mihomo v1.19.33` and `SagerNet/sing-box v1.14.4`, retained for historical reference and `--recompute-stats` auditability until re-measured side-by-side on identical hardware/device.

All raw per-round samples, aggregated error distributions (`mean`, `stdev`, `median`, `iqr`, `min`, `max`, `ci95_half_width`, `cv_pct`), and exact Welch's $t$-test recomputations are committed in [`docs/benchmarks_latest.json`](benchmarks_latest.json) and auditable via [`scripts/run_comparative_benchmarks.py`](../scripts/run_comparative_benchmarks.py) (`--recompute-stats docs/benchmarks_latest.json`) and [`crates/proxy-cli/src/bench_tun.rs`](../crates/proxy-cli/src/bench_tun.rs).

---

## 1. Fresh Live `v0.5.21` Release Benchmarks (`smoltcp 0.14.0`, `2026-12-14`)

### 1.1 `v0.5.21` Test Environment

| Property | Value |
|---|---|
| **`rust-clash` Version** | **`v0.5.21`** (`smoltcp 0.14.0`, `lto = "thin"`, `strip = "symbols"`, embedded React Web UI included) |
| **Rust Toolchain** | `rustc 1.100.0 (0ef1bc386 2026-11-09)` |
| **Measured At (UTC)** | `2026-12-14T20:02:51Z` |
| **Operating System** | `Linux 6.18.65 x86_64 (glibc 2.39)` |
| **CPU Model** | `Intel(R) Xeon(R) CPU @ 2.30GHz` (`2` logical vCPUs) |
| **Upstream SS-2022 Server** | Local offline `rust-clash v0.5.21 server ss` (`2022-blake3-aes-256-gcm`, SIP022 TCP + UDP, loopback; zero external network downloads) |
| **Rounds & Statistics** | **`6` rounds** per suite; `Mean ± SD` (`± 95%` two-sided Student-$t$ CI, $\text{df} = 5$, $t_{0.975, 5} = 2.5706$), `Median (IQR)`, `[min .. max]` |
| **Build Command** | `cargo build --release --offline -p proxy-cli --bin rust-clash` (`26.09 MiB` / `27,355,424 B`) |

> **Methodology Transparency Note**: Because this offline VM does not have `mihomo`, `sing-box`, or external `shadowsocks-rust` (`ssserver`) binaries preinstalled, and because its CPU (`Xeon @ 2.30GHz`), kernel (`Linux 6.18.65`), and in-VM `rust-clash server ss` upstream differ from the `2026-11-09` `v0.2.0` host (`Xeon Platinum 8481C`, `Linux 6.12.105+`, external `ssserver v1.25.0`), these `v0.5.21` numbers are reported independently and are **not** cross-host tested against historical `v0.2.0` `mihomo`/`sing-box` measurements.

### 1.2 `v0.5.21` Mixed Inbound (`SOCKS5` TCP/UDP + Local `redir-host` DNS -> `SS-2022`, `n = 6` Rounds)

| Metric (`rust-clash v0.5.21`) | Mean ± SD (`± 95% CI`) | Median (`IQR`) | Range `[min .. max]` | Notes |
|---|---:|---:|---:|---|
| **Binary Size** | **`26.09 MiB`** | `26.09 MiB` (`0.00`) | `[26.09 .. 26.09]` | `27,355,424 B` stripped release binary incl. Web UI, `smoltcp 0.14.0`, MCP, QUIC/VLESS-PQ/AnyTLS/SS-2022 |
| **Cold Startup Ready (ms)** | **`22.09 ± 0.09`** (`±0.10`) | **`22.12`** (`0.13`) | `[21.98 .. 22.22]` | `CV = 0.43%` across 6 fresh process launches |
| **Idle CPU (`2.0 s` window, %)** | **`0.083 ± 0.204`** (`±0.214`) | **`0.000`** (`0.000`) | `[0.000 .. 0.499]` | `5/6` rounds measured `0.000%`; `1/6` recorded a single 10 ms jiffy (`0.499%`) |
| **Idle Memory `VmRSS` (MiB)** | **`15.81 ± 0.31`** (`±0.32`) | **`15.86`** (`0.16`) | `[15.25 .. 16.16]` | `/proc/<pid>/statm` after `2.0 s` idle window |
| **Peak Memory `VmRSS` (MiB, 8-stream `128 MiB`)** | **`18.78 ± 0.60`** (`±0.63`) | **`18.80`** (`0.23`) | `[17.88 .. 19.76]` | `20 ms` background sampler during `8 × 16 MiB` concurrent encrypted transfer |
| **TCP 1-Stream (`32 MiB`, Mbps)** | **`2,241.7 ± 315.9`** (`±331.5`) | **`2,357.9`** (`165.8`) | `[1,624.9 .. 2,485.3]` | Client + `rust-clash server ss` sharing 2 vCPUs (`2022-blake3-aes-256-gcm`) |
| **TCP 8-Stream (`128 MiB`, Mbps)** | **`2,148.6 ± 480.9`** (`±504.7`) | **`2,244.8`** (`243.1`) | `[1,210.3 .. 2,519.0]` | `2.15 Gbps` sustained multi-stream AEAD on 2 vCPUs |
| **Encrypted Echo RTT `P50 / P95 / P99` (ms)** | **`0.867 ± 0.061`** / `1.223 ± 0.099` / `1.609 ± 0.235` | **`0.863`** / `1.235` / `1.510` | `P50 [0.793 .. 0.936]`<br>`P99 [1.419 .. 1.968]` | `900` total 64 B encrypted echoes (`6 × 150`) |
| **SOCKS5 Setup `P50 / P95 / P99` (ms)** | `8.638 ± 2.365` / `10.079 ± 2.523` / `12.426 ± 3.638` | `8.638` / `10.149` / `12.161` | `P50 [5.566 .. 11.915]`<br>`P99 [7.743 .. 17.331]` | Includes synchronous Linux `/proc` process lookup on connection open (see §4.2) |
| **UDP Associate Loss & Rate (`3,000` pkts)** | **`0.00 ± 0.00 %`**, `2,833.7 ± 102.2 PPS` (`±107.2`) | `2,815.5 PPS` (`71.2`) | `[2,751 .. 3,028]` | `0` drops across `6 × 500` SIP022 encrypted UDP datagrams |
| **UDP Associate RTT `P50 / P95 / P99` (ms)** | **`0.315 ± 0.008`** / `0.481 ± 0.087` / `0.769 ± 0.181` | **`0.315`** / `0.469` / `0.741` | `P50 [0.303 .. 0.325]`<br>`P99 [0.537 .. 1.070]` | Stable `CV = 2.39%` on `P50` |
| **Local DNS `redir-host` `P50 / P95 / P99` (ms)** | **`0.086 ± 0.013`** / `0.292 ± 0.052` / `0.405 ± 0.040` | **`0.080`** / `0.280` / `0.399` | `P50 [0.075 .. 0.104]`<br>`P99 [0.351 .. 0.451]` | Cached `P50`: **`0.080 ± 0.011 ms`** (`2,400` total queries) |

### 1.3 `v0.5.21` Local Fake-IP DNS Synthesis (`198.18.0.1/15`, `n = 6` Rounds, `2,400` Verified Queries)

Every response (`400/400` per round; `2,400/2,400` total) was verified to return a valid synthetic IPv4 A record inside `198.18.0.0/15`:

| Fake-IP DNS Metric (`198.18.0.1/15`) | Mean ± SD (`± 95% CI`) | Median (`IQR`) | Range `[min .. max]` |
|---|---:|---:|---:|
| **Uncached New Allocation `P50 / P95 / P99` (ms)** (`600` unique domains) | **`0.085 ± 0.002`** / `0.180 ± 0.047` / `0.310 ± 0.034` | **`0.084`** / `0.167` / `0.308` | `P50 [0.083 .. 0.089]` · `P99 [0.265 .. 0.369]` |
| **Warm Cached Lookup `P50 / P95 / P99` (ms)** (`1,800` repeat lookups) | **`0.082 ± 0.002`** / `0.162 ± 0.044` / `0.277 ± 0.135` | **`0.081`** / `0.152` / `0.268` | `P50 [0.080 .. 0.085]` · `P99 [0.141 .. 0.521]` |
| **Combined `P50 / P95 / P99` (ms)** (`2,400` queries, `100%` verified) | **`0.083 ± 0.001`** / `0.166 ± 0.028` / `0.317 ± 0.096` | **`0.082`** / `0.159` / `0.307` | `P50 [0.081 .. 0.085]` · `P99 [0.193 .. 0.489]` |

### 1.4 `v0.5.21` Actual L3 `smoltcp 0.14.0` TUN Data Path (`rust-clash bench-tun`, `MTU 1500 -> SS-2022`, `n = 6` Rounds)

Drives real IPv4 `MTU 1500` (`MSS 1,460 B`) packets through [`VirtualTunHandle`](../crates/proxy-core/src/inbound/tun.rs) (`smoltcp 0.14.0` checksum validation, sliding-window TCP segmentation/reassembly, desktop `64 KiB × 2` socket ring buffers, `256 KiB/dir` byte-bounded flow queues, `0 B` persistent downlink heap read buffer, `TUN_PACKET_QUEUE_CAPACITY = 4096`, stateful UDP NAT, and port-53 DNS hijack) -> `ProxyEngine` -> `2022-blake3-aes-256-gcm` -> local `rust-clash v0.5.21 server ss`:

| TUN Path Metric (`MTU 1500 -> smoltcp 0.14.0 -> SS-2022`) | Mean ± SD (`± 95% CI`) | Median (`IQR`) | Range `[min .. max]` | Notes |
|---|---:|---:|---:|---|
| **TUN Idle `VmRSS` (MiB)** | **`11.90 ± 0.21`** (`±0.22`) | **`11.91`** (`0.18`) | `[11.65 .. 12.26]` | `CV = 1.78%` |
| **TUN Peak `VmRSS` (MiB, 4 concurrent L3 streams)** | **`25.37 ± 1.07`** (`±1.12`) | **`24.99`** (`0.73`) | `[24.54 .. 27.41]` | Desktop `64 KiB × 2` ring buffers + `256 KiB/dir` byte-bounded flow queues |
| **TUN TCP 1-Stream (`16 MiB`, `MSS 1460`, Mbps)** | **`1,637.7 ± 113.5`** (`±119.1`) | **`1,634.3`** (`64.9`) | `[1,490.1 .. 1,833.4]` | **`1.64 Gbps`** single-stream L3 userspace TCP (`CV = 6.93%`) |
| **TUN TCP 4-Stream Concurrent (`32 MiB`, Mbps)** | **`2,146.4 ± 225.1`** (`±236.2`) | **`2,184.0`** (`376.6`) | `[1,859.7 .. 2,370.8]` | **`2.15 Gbps`** sustained — matches Mixed 8-stream ceiling on this 2-vCPU VM |
| **TUN L3 TCP `SYN -> SYN-ACK -> ACK` (`P50 / P95`, ms)** | **`0.195 ± 0.011`** / **`0.332 ± 0.051`** | **`0.195`** / **`0.329`** | `P50 [0.182 .. 0.209]`<br>`P95 [0.265 .. 0.401]` | Sub-`350 µs` `smoltcp 0.14.0` userspace TCP 3-way handshake |
| **TUN Encrypted Echo RTT (`P50 / P95`, ms)** | `8.277 ± 2.414` / `9.735 ± 2.956` | `8.424` / `9.407` | `P50 [4.881 .. 11.513]`<br>`P95 [5.851 .. 13.349]` | Includes lazy first-byte `tracker::open` Linux `/proc` process lookup (see §4.2) |
| **TUN Encrypted UDP NAT (`2,400` pkts, `6 × 400`)** | **`0.00 %` loss**, `2,669.0 ± 121.5 PPS` (`±127.5`) | `2,710.5 PPS` (`3.0`) | `[2,423 .. 2,749]` | `0` drops; RTT `P50 0.357 ± 0.029 ms`, `P95 0.466 ± 0.034 ms` |
| **TUN Port-53 DNS Hijack (`1,800` pkts, `6 × 300`)** | **`0.061 ± 0.023 ms`** (`P95 0.362 ms`) | **`0.048 ms`** (`0.027`) | `P50 [0.045 .. 0.098]` | Cached **`P50 0.040 ± 0.029 ms`** (median `0.025 ms`, `25 µs` in-band L3 hijack) |

---

## 2. Architectural & Code-Verified `v0.5.21` TUN Memory & Power Budget Reductions

> **Verification Scope**: The figures below are **architectural / code- & unit-test-verified** directly against [`crates/proxy-core/src/inbound/tun.rs`](../crates/proxy-core/src/inbound/tun.rs) and [`crates/proxy-core/src/platform/socket_protect.rs`](../crates/proxy-core/src/platform/socket_protect.rs) (distinct from the runtime benchmark measurements in §1).

| Resource / Power Parameter | `<= v0.5.20` | `v0.5.21` (`smoltcp 0.14.0`) | Verified Change | Code Reference & Mechanism |
|---|---:|---:|---|---|
| **Desktop Per-Flow TUN Memory** | `192 KiB/flow` | **`128 KiB/flow`** | **`-33%`** (`-64 KiB/flow`) | `TUN_TCP_SOCKET_BUF_SIZE = 64 KiB × 2` (RX+TX) + eliminated persistent `64 KiB` downlink `Vec` via transient `16 KiB` stack buffer inside `poll_fn` (`tun.rs`) |
| **Mobile (`Android`/`iOS`) Per-Flow TUN Memory** | `192 KiB/flow` | **`64 KiB/flow`** | **`-67%`** (**`3×` lower**) | `#[cfg(any(target_os = "android", target_os = "ios"))] TUN_TCP_SOCKET_BUF_SIZE = 32 KiB × 2` (`>500 Mbps/stream` over `<0.5 ms` local `tun0`) + `0 B` persistent downlink heap (`tun.rs`) |
| **Congested Per-Flow Queue Cap** | `2–4 MiB/dir` (unbounded chunk sizes × 64 slots) | **`256 KiB/dir`** | **`8×–16×` lower peak cap** | `TUN_FLOW_MAX_QUEUED_BYTES = 256 * 1024` atomic `FlowByteBudget` per direction on `to_remote`/`from_remote` (`tun.rs`) |
| **Mobile Outbound `TCP_KEEPIDLE` / `KEEPINTVL`** | `45 s` / `15 s` | **`180 s` / `30 s`** | **`4×` fewer radio wakeups** | `MOBILE_OUTBOUND_TCP_KEEPIDLE_SECS = 180`, `MOBILE_OUTBOUND_TCP_KEEPINTVL_SECS = 30` (`socket_protect.rs`) |
| **Local `tun0` `smoltcp` Keep-Alive / Timeout** | `45 s` / `120 s` | **`120 s` / `180 s`** | **`~2.7×` fewer timer wakeups** | `TUN_SMOLTCP_TCP_KEEPALIVE = 120s`, `TUN_SMOLTCP_TCP_TIMEOUT = 180s`, `TUN_IDLE_SWEEP_INTERVAL = 2s`, `PollResult`-gated polling (`tun.rs`) |

---

## 3. Real-Device Android Handset Telemetry & Pending Comparative Mobile Matrix

### 3.1 Physical Handset Real-Device Soak (`HONOR BVL-AN00`, `v0.5.20 (49)`)

Measured on a physical **`HONOR BVL-AN00`** (MagicOS, Android 17 API 37 `arm64-v8a`) running `rust-clash v0.5.20 (versionCode 49)` as a continuous daily-driver VPN (full telemetry logged in [`docs/USER_ACCEPTANCE_TESTS.md`](USER_ACCEPTANCE_TESTS.md)):

| Real-Device Telemetry Metric | Observed Result (`HONOR BVL-AN00`, `v0.5.20 (49)`) |
|---|---|
| **Continuous Tunnel Uptime** | **`13.4 h`** (screen-on + overnight Doze) |
| **Total Tunnel Traffic** | **`2.62 GB`** |
| **`PROXY` Connection Success Rate** | **`3,616 / 3,616` (`0%` failure)** |
| **Private Memory (`RssAnon`)** | **`63.59–84.91 MB`** (full Android JVM + Jetpack Compose + Rust `libproxy_ffi.so`; bounded, zero leak slope) |
| **Post-Sleep Wake Resyncs & Long-Lived Flows** | **`37 / 37`** wake resyncs succeeded; **`7.58 h`** push sockets survived `23` wake resyncs; **`3.36 h`** Feishu QUIC call; **`0` crashes** |
| **Prior `v0.5.0`–`v0.5.2` 5G Doze Baseline** | `9.77 h` soak: **`~1.1%/h`** 5G deep-Doze total device drain; **`41–42 ms`** Wi-Fi ↔ 5G handoff |

### 3.2 Controlled Mobile Comparative Benchmark Status

- **Samsung Galaxy S23 8-Hour Comparative Battery & Concurrency Benchmark** (`RustClash v0.5.21` vs `Mihomo` vs `sing-box` vs `No VPN` — 8h screen-off Wi-Fi/5G standby, 1h video, 300 idle TCP flows, 50× Wi-Fi/5G switches, 72h soak): **Pending physical device execution**; full reproducible protocol and exact `adb` commands are documented in [`docs/USER_ACCEPTANCE_TESTS.md`](USER_ACCEPTANCE_TESTS.md).

---

## 4. Honest Engineering Interpretation, `v0.5.21` Findings & Limitations

1. **No Cross-Host Mixing Between `v0.5.21` and Historical `v0.2.0`**:
   - The fresh `v0.5.21` run (§1) executed on a `2.30 GHz` 2-vCPU Linux `6.18.65` VM with `rust-clash server ss` sharing the same 2 vCPUs (`2.24 Gbps` Mixed 1-stream, `2.15 Gbps` Mixed 8-stream, `1.64 Gbps` TUN 1-stream, `2.15 Gbps` TUN 4-stream).
   - The historical `v0.2.0` comparative run (§5) executed on an `Intel Xeon Platinum 8481C` Linux `6.12.105+` VM against external `shadowsocks-rust v1.25.0 ssserver`. Cross-host throughput/latency ratios must **never** be inferred between different CPUs/kernels/upstreams.
2. **Actionable `v0.5.21` Linux Measurement Finding — Synchronous `/proc` Process Attribution on Connection Open**:
   - In the fresh `v0.5.21` run, post-handshake encrypted echo RTT is **`0.867 ms` (`P50`)**, pure `smoltcp 0.14.0` L3 3-way handshake is **`0.195 ms` (`P50`)**, and Fake-IP / L3 DNS hijack latencies are **`25–85 µs` (`P50`)**.
   - However, **per-connection setup latency** on Linux measured **`8.638 ms` (`P50`, growing `5.57 ms` in R1 -> `11.92 ms` in R6)** in Mixed mode and **`8.277 ms` (`P50`, growing `4.88 ms` -> `11.51 ms`)** in `bench-tun`'s lazy first-byte echo test.
   - **Verified root cause**: [`ConnectionTracker::resolve_source_process`](../crates/proxy-core/src/tracker/mod.rs) calls [`find_local_process_nonblocking`](../crates/proxy-core/src/platform/process.rs) on every newly opened local/RFC1918 TCP connection (for Connections UI attribution even when no `PROCESS-NAME` rule is configured), which synchronously parses `/proc/net/tcp` and scans `/proc/<pid>/fd`. Across rapid back-to-back loopback benchmark rounds, kernel `TIME_WAIT` entries accumulate in `/proc/net/tcp` (60 s window), linearly increasing lookup time per connection.
   - **Follow-up optimization target (`v0.5.22`)**: Skip `/proc` process scans when no `PROCESS-NAME`/`PROCESS-PATH` rules exist (or offload UI attribution asynchronously / migrate Linux lookup to `NETLINK_SOCK_DIAG`), which is expected to restore sub-millisecond Linux loopback connection setup latency.
3. **TUN Data-Path Headroom**:
   - Even on 2 vCPUs sharing CPU with the local SS-2022 server, `smoltcp 0.14.0` L3 TUN sustains **`1.64 Gbps` 1-stream** and **`2.15 Gbps` 4-stream** (`0.00%` UDP loss, `25.37 MiB` peak desktop RSS), exceeding gigabit fiber, Wi-Fi 6E, and 5G physical rates. Linux `IFF_VNET_HDR` / GSO-GRO batching remains the primary future lever for >5 Gbps 10GbE desktop TUN workloads.
   - Real Linux kernel `/dev/net/tun` + `ip rule` + `SO_MARK` E2E verification runs in GitHub Actions inside an isolated `ip netns` via [`scripts/ci_linux_netns_tun_test.sh`](../scripts/ci_linux_netns_tun_test.sh).

---

## 5. Historical `v0.2.0` Multi-Round Comparative Baseline (`2026-11-09`, Retained Unmodified)

> **Historical Status**: This section preserves the unmodified `2026-11-09` **`rust-clash v0.2.0`** vs **`MetaCubeX/mihomo v1.19.33`** vs **`SagerNet/sing-box v1.14.4`** 6-round balanced Latin-square dataset committed in [`docs/benchmarks_latest.json`](benchmarks_latest.json). Treat all Mihomo / sing-box comparisons below as **historical `v0.2.0` baseline** until re-measured side-by-side on identical hardware/device.

### 5.1 Historical Test Environment & Supply-Chain Pins (`2026-11-09`)

| Property | Value |
|---|---|
| **Measured At (UTC)** | `2026-11-09T03:15:17Z` (`v0.2.0` historical comparative baseline) |
| **Operating System** | `Linux 6.12.105+ x86_64 (Debian 12 / glibc 2.36)` |
| **CPU Model** | `Intel(R) Xeon(R) Platinum 8481C` (`2` logical vCPUs) |
| **Rounds & Interleaving** | **`6` rounds** — complete **`6`-permutation balanced Latin square** (`A-B-C`, `B-C-A`, `C-A-B`, `A-C-B`, `C-B-A`, `B-A-C`) |
| **Statistical Hypothesis Test** | Two-sided **Welch's two-sample $t$-test** ($\alpha = 0.05$, Satterthwaite $\text{df}$), 95% Student-$t$ CIs ($\text{df} = 5$, $t_{0.975, 5} = 2.5706$) |
| **Neutral Upstream Proxy Server** | Official `shadowsocks-rust v1.25.0` (`ssserver -U`), SHA-256 `8439bf43c324b0fc273e663d0b1f8926fd8f666cbd1e0fd59b35096f0e778e92` |
| **Encrypted Wire Protocol** | **Shadowsocks-2022 (`2022-blake3-aes-256-gcm`)** — SIP022 AEAD stream (TCP) + SIP022 encrypted datagrams (UDP) |
| **Reference Engine 1** | `MetaCubeX/mihomo v1.19.33` (`linux-amd64-compatible`), SHA-256 `386508bfb1c72c43b6a0eda73708ecdce82546581b0ebcb16366c53757c622b6` |
| **Reference Engine 2** | `SagerNet/sing-box v1.14.4` (`linux-amd64`), SHA-256 `699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968` |

### 5.2 Historical Multi-Round Comparative Results — Mixed Inbound (`n = 6` Interleaved Rounds, `v0.2.0`)

Values are reported on two lines per cell:
- Top: **`Mean ± SD`** (`± 95% Student-t CI half-width`)
- Bottom: **`Median (IQR)`** `[min .. max]`

| Metric | `rust-clash v0.2.0` (Rust, historical) | `mihomo v1.19.33` (Go) | `sing-box v1.14.4` (Go) | Exact Welch's $t$-Test Verdict ($\alpha = 0.05$, two-sided) |
|---|---:|---:|---:|---|
| **Binary Size** | **`20.02 MiB`** *(incl. Web UI)* | `59.20 MiB` | `77.64 MiB` | **Deterministic** (`0` variance): **`2.96x` smaller** than `mihomo`; **`3.88x` smaller** than `sing-box` |
| **Cold Startup Ready (ms)** | `22.87 ± 12.37` (`±12.98`)<br>**`21.00 (15.49)`** `[10.58..42.59]` | `25.64 ± 6.89` (`±7.23`)<br>`21.44 (7.45)` `[21.15..37.11]` | `43.51 ± 4.19` (`±4.40`)<br>`41.91 (0.64)` `[41.38..52.04]` | vs `mihomo`: **ns** (`t = -0.478`, `df = 7.83`, `p = 0.6457`);<br>vs `sing-box`: **Significant** (`t = -3.869`, `df = 6.13`, `p = 0.0079`) |
| **Idle CPU (%)** | **`0.00 ± 0.00`** (`±0.00`)<br>**`0.00 (0.00)`** `[0.00..0.00]` | `0.17 ± 0.26` (`±0.27`)<br>`0.00 (0.37)` `[0.00..0.50]` | **`0.00 ± 0.00`** (`±0.00`)<br>**`0.00 (0.00)`** `[0.00..0.00]` | vs `mihomo`: **ns** (`t = -1.581`, `df = 5.00`, `p = 0.1747`);<br>vs `sing-box`: **ns** (`t = 0.000`, `df = 10.00`, `p = 1.0000`) |
| **Idle Memory `VmRSS` (MiB)** | **`9.63 ± 0.20`** (`±0.21`)<br>**`9.59 (0.25)`** `[9.41..9.95]` | `39.49 ± 0.93` (`±0.98`)<br>`39.94 (1.30)` `[38.16..40.33]` | `54.35 ± 0.53` (`±0.56`)<br>`54.21 (0.30)` `[53.85..55.36]` | vs `mihomo`: **Significant** (`t = -76.647`, `p = 1.614e-09`, `4.10x` lower);<br>vs `sing-box`: **Significant** (`t = -192.457`, `p = 2.253e-13`, `5.64x` lower) |
| **Peak Memory `VmRSS` (MiB)** | **`13.80 ± 0.28`** (`±0.29`)<br>**`13.76 (0.39)`** `[13.51..14.19]` | `60.76 ± 1.11` (`±1.17`)<br>`60.92 (1.37)` `[58.92..61.81]` | `56.73 ± 0.52` (`±0.54`)<br>`56.69 (0.36)` `[56.11..57.64]` | vs `mihomo`: **Significant** (`t = -100.523`, `p = 2.281e-10`, `4.40x` lower);<br>vs `sing-box`: **Significant** (`t = -179.117`, `p = 3.804e-15`, `4.11x` lower) |
| **TCP 1-Stream (`32 MiB`, Mbps)** | `5,747.5 ± 1,954.5` (`±2,051.1`)<br>`6,303.8 (927.7)` `[1,898..7,222]` | `5,556.2 ± 442.7` (`±464.6`)<br>`5,615.6 (517.7)` `[4,869..6,057]` | **`7,743.4 ± 771.9`** (`±810.1`)<br>**`7,980.2 (303.7)`** `[6,224..8,369]` | vs `mihomo`: **ns** (`t = +0.234`, `p = 0.8236`);<br>vs `sing-box`: **ns** (`t = -2.326`, `p = 0.0555`; R1 cold-VM dip widens `rust-clash` variance) |
| **TCP 8-Stream (`128 MiB`, Mbps)** | `5,347.0 ± 1,305.3` (`±1,369.9`)<br>`5,833.4 (123.7)` `[2,689..6,036]` | `5,428.9 ± 510.7` (`±536.0`)<br>`5,381.2 (467.5)` `[4,725..6,214]` | **`6,077.9 ± 286.5`** (`±300.7`)<br>**`6,036.8 (348.6)`** `[5,803..6,544]` | vs `mihomo`: **ns** (`t = -0.143`, `p = 0.8906`);<br>vs `sing-box`: **ns** (`t = -1.340`, `p = 0.2332`) |
| **SOCKS5 Setup `P50` (ms)** | `0.255 ± 0.066` (`±0.070`)<br>**`0.229 (0.003)`** `[0.227..0.391]` | **`0.252 ± 0.038`** (`±0.040`)<br>`0.246 (0.045)` `[0.207..0.311]` | `0.398 ± 0.032` (`±0.033`)<br>`0.406 (0.030)` `[0.349..0.439]` | vs `mihomo`: **ns** (`t = +0.107`, `p = 0.9177`);<br>vs `sing-box`: **Significant** (`t = -4.748`, `p = 0.0020`) |
| **SOCKS5 Setup `P95` (ms)** | **`0.353 ± 0.121`** (`±0.127`)<br>**`0.314 (0.015)`** `[0.272..0.598]` | `0.525 ± 0.126` (`±0.132`)<br>`0.500 (0.139)` `[0.413..0.743]` | `0.564 ± 0.030` (`±0.031`)<br>`0.554 (0.043)` `[0.534..0.606]` | vs `mihomo`: **Significant** (`t = -2.407`, `p = 0.0369`);<br>vs `sing-box`: **Significant** (`t = -4.144`, `p = 0.0070`) |
| **Encrypted Echo RTT `P50` (ms)** | **`0.194 ± 0.042`** (`±0.044`)<br>**`0.178 (0.004)`** `[0.173..0.280]` | `0.339 ± 0.020` (`±0.021`)<br>`0.333 (0.010)` `[0.314..0.374]` | `0.274 ± 0.023` (`±0.024`)<br>`0.269 (0.029)` `[0.246..0.309]` | vs `mihomo`: **Significant** (`t = -7.580`, `p = 1.151e-04`, `42.8%` lower);<br>vs `sing-box`: **Significant** (`t = -4.038`, `p = 0.0040`, `29.2%` lower) |
| **Encrypted Echo RTT `P95` (ms)** | **`0.324 ± 0.083`** (`±0.087`)<br>**`0.310 (0.050)`** `[0.239..0.477]` | `0.566 ± 0.074` (`±0.078`)<br>`0.553 (0.074)` `[0.474..0.684]` | `0.437 ± 0.033` (`±0.034`)<br>`0.446 (0.040)` `[0.384..0.468]` | vs `mihomo`: **Significant** (`t = -5.360`, `p = 3.316e-04`);<br>vs `sing-box`: **Significant** (`t = -3.127`, `p = 0.0182`) |
| **UDP Associate Loss (%)** | **`0.0 ± 0.0 %`** (`3,000` pkts) | **`0.0 ± 0.0 %`** (`3,000` pkts) | **`0.0 ± 0.0 %`** (`3,000` pkts) | vs `mihomo`: **ns** (`p = 1.0000`); vs `sing-box`: **ns** (`p = 1.0000`) |
| **UDP Associate Rate (PPS)** | `11,629.5 ± 1,407.3` (`±1,476.9`)<br>`11,595.0 (1,945.0)` `[10,189..13,730]` | `10,200.3 ± 427.1` (`±448.3`)<br>`10,035.5 (339.8)` `[9,802..10,977]` | **`12,642.2 ± 930.0`** (`±976.0`)<br>**`12,203.0 (1,212.5)`** `[11,901..14,122]` | vs `mihomo`: **ns** (`t = +2.380`, `p = 0.0554`);<br>vs `sing-box`: **ns** (`t = -1.470`, `p = 0.1768`) |
| **UDP Associate `P95` RTT (ms)** | `0.103 ± 0.002` (`±0.002`)<br>`0.103 (0.002)` `[0.101..0.105]` | `0.123 ± 0.009` (`±0.010`)<br>`0.125 (0.007)` `[0.107..0.134]` | **`0.098 ± 0.007`** (`±0.007`)<br>`0.101 (0.005)` `[0.085..0.103]` | vs `mihomo`: **Significant** (`t = -5.105`, `p = 0.0032`);<br>vs `sing-box`: **ns** (`t = +1.970`, `p = 0.1009`) |
| **DNS Latency `P50` (ms)** | **`0.026 ± 0.001`** (`±0.001`)<br>**`0.026 (0.001)`** `[0.025..0.027]` | `0.046 ± 0.002` (`±0.002`)<br>`0.045 (0.003)` `[0.043..0.049]` | `0.049 ± 0.005` (`±0.005`)<br>`0.048 (0.008)` `[0.045..0.056]` | vs `mihomo`: **Significant** (`t = -19.551`, `p = 7.237e-07`, `1.77x` faster);<br>vs `sing-box`: **Significant** (`t = -11.106`, `p = 7.470e-05`, `1.88x` faster) |

*(Additional historical `v0.2.0` metrics in [`benchmarks_latest.json`](benchmarks_latest.json): `udp_rtt_p50_ms` vs `mihomo` `t = -1.157, p = 0.2781` [ns] / vs `sing-box` `t = +1.878, p = 0.1033` [ns]; `dns_p95_ms` vs `mihomo` `t = -7.010, p = 3.675e-05` [SIG] / vs `sing-box` `t = -5.021, p = 0.0028` [SIG]; `dns_cached_p50_ms` vs `mihomo` `t = -17.799, p = 4.345e-06` [SIG] / vs `sing-box` `t = -5.039, p = 0.0039` [SIG]. Historical `v0.2.0` `smoltcp 0.12` TUN baseline on `Xeon Platinum 8481C` + external `ssserver v1.25.0` is preserved under `historical_v0_2_0_tun_l3_path`: `9.46 ± 0.13 MiB` idle RSS, `24.34 ± 0.45 MiB` peak RSS, `1,930.2 ± 337.4 Mbps` 1-stream, `2,621.6 ± 142.7 Mbps` 4-stream, `0.0%` UDP loss, `0.033 ms` DNS hijack `P50`.)*

---

## 6. Reproducing & Auditing the Benchmarks

```bash
# 1. Recompute & verify exact two-sample Welch's t-tests (historical v0.2.0 3-engine dataset)
#    and inspect the fresh v0.5.21 L3 smoltcp 0.14.0 TUN distributions (offline, zero network needed)
python3 scripts/run_comparative_benchmarks.py --recompute-stats docs/benchmarks_latest.json

# 2. Execute a full 6-round balanced Latin-square (rust-clash vs mihomo vs sing-box) + L3 TUN run
#    (requires outbound internet to download SHA-256-pinned mihomo, sing-box, and ssserver releases)
python3 scripts/run_comparative_benchmarks.py \
  --rounds 6 \
  --idle-seconds 2.0 \
  --cache-dir /tmp/rust-clash-bench-cache \
  --cargo-target-dir target \
  --json-out docs/benchmarks_latest.json
```
