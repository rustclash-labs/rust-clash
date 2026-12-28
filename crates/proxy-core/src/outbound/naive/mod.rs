pub mod h2_tunnel;
pub mod h3_tunnel;
pub mod padding;
pub mod server;

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use bytes::BytesMut;
use parking_lot::Mutex;
use rustls::pki_types::CertificateDer;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::RwLock as AsyncRwLock,
};

use crate::{
    addr::TargetAddr,
    dns::{FakeIpDnsEngine, wire::QTYPE_HTTPS},
    outbound::{
        AsyncStream, BoxedStream, OutboundHandler, OutboundUdpSession,
        anytls::uot::{
            AnyTlsUdpSession, UOT_V1_SP_MAGIC_DOMAIN, UOT_V2_MAGIC_DOMAIN, encode_uot_v2_request,
        },
        naive::{
            h2_tunnel::{H2PoolSettings, H2TunnelPool},
            h3_tunnel::{H3PoolSettings, H3TunnelPool},
            padding::{
                NaiveVariant1Stream, PADDING_HEADER, PADDING_TYPE_REQUEST_HEADER, PaddingType,
            },
        },
        quic_common::QuicCongestionControl,
        with_handshake_timeout,
    },
    platform::socket_protect::protected_tcp_connect_host_with_dns,
};

pub const DEFAULT_NAIVE_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";

#[cfg(target_os = "android")]
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;
#[cfg(not(target_os = "android"))]
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 600;

#[cfg(target_os = "android")]
pub const DEFAULT_TUNNEL_TIMEOUT_SECS: u64 = 600;
#[cfg(not(target_os = "android"))]
pub const DEFAULT_TUNNEL_TIMEOUT_SECS: u64 = 1800;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NaiveProtocol {
    #[default]
    Https,
    Quic,
    Http,
}

impl NaiveProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Quic => "quic",
            Self::Http => "http",
        }
    }

    pub fn parse_opt(raw: Option<&str>) -> io::Result<Self> {
        let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::Https);
        };
        if s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("h2") {
            Ok(Self::Https)
        } else if s.eq_ignore_ascii_case("quic") || s.eq_ignore_ascii_case("h3") {
            Ok(Self::Quic)
        } else if s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("h1") {
            Ok(Self::Http)
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported NaiveProxy protocol '{s}' (expected https, quic, or http)"),
            ))
        }
    }
}

#[derive(Clone, Debug)]
pub struct NaiveEchConfig {
    pub static_config_list: Option<Vec<u8>>,
    pub query_server_name: String,
}

struct CachedEchEntry {
    config_list: Vec<u8>,
    expires_at: Instant,
}

/// Resolves and TTL-caches TLS `ECHConfigList` bytes from static config or DNS `HTTPS` (TYPE 65) RRs.
pub struct NaiveEchResolver {
    cfg: NaiveEchConfig,
    cache: AsyncRwLock<Option<CachedEchEntry>>,
}

impl NaiveEchResolver {
    pub fn new(cfg: NaiveEchConfig) -> Self {
        Self {
            cfg,
            cache: AsyncRwLock::new(None),
        }
    }

    pub async fn resolve_ech_config_list(
        &self,
        dns: Option<&FakeIpDnsEngine>,
    ) -> io::Result<Vec<u8>> {
        if let Some(static_bytes) = &self.cfg.static_config_list {
            return Ok(static_bytes.clone());
        }
        {
            let guard = self.cache.read().await;
            if let Some(entry) = guard.as_ref()
                && Instant::now() < entry.expires_at
            {
                return Ok(entry.config_list.clone());
            }
        }
        let Some(dns_engine) = dns else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "ECH dynamic DNS query requires FakeIpDnsEngine when ech-opts.config is omitted",
            ));
        };
        let (configs, min_ttl) = dns_engine
            .query_https_ech_configs(&self.cfg.query_server_name)
            .await
            .map_err(|e| e.into_io())?;
        let raw_ech = configs.into_iter().next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "no HTTPS (TYPE {}) ECH config record found for '{}'",
                    QTYPE_HTTPS, self.cfg.query_server_name
                ),
            )
        })?;
        // Validate upfront before caching so broken RR payloads fail closed immediately.
        crate::crypto::tls::validate_ech_config_list(&raw_ech)?;
        let ttl_secs = min_ttl.unwrap_or(60).clamp(30, 3600);
        *self.cache.write().await = Some(CachedEchEntry {
            config_list: raw_ech.clone(),
            expires_at: Instant::now() + Duration::from_secs(u64::from(ttl_secs)),
        });
        Ok(raw_ech)
    }
}

#[derive(Clone)]
pub struct NaiveOutboundConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub protocol: NaiveProtocol,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub custom_ca_pem: Option<String>,
    pub extra_ca_der: Vec<CertificateDer<'static>>,
    pub alpn: Vec<Vec<u8>>,
    pub ech: Option<NaiveEchConfig>,
    pub padding: bool,
    pub insecure_concurrency: usize,
    pub idle_timeout: Duration,
    pub tunnel_timeout: Duration,
    pub extra_headers: HashMap<String, String>,
    pub congestion: QuicCongestionControl,
    pub udp: bool,
    pub udp_over_tcp: bool,
    pub udp_over_tcp_version: u8,
}

enum NaivePoolBackend {
    Https(H2TunnelPool),
    Quic(H3TunnelPool),
    Http {
        basic_auth_header: Option<String>,
        low_power: Arc<AtomicBool>,
    },
}

/// Pure-Rust NaiveProxy outbound supporting `HTTPS` (HTTP/2 + HTTP/1.1 ALPN fallback),
/// `QUIC` (HTTP/3 over Quinn), `HTTP` (HTTP/1.1), Variant1 bidirectional padding,
/// custom trust root PEM CA, optional ECH, tunnel rotation, and UoT v1/v2.
pub struct NaiveOutbound {
    cfg: NaiveOutboundConfig,
    backend: NaivePoolBackend,
    dns: Option<Arc<FakeIpDnsEngine>>,
}

impl NaiveOutbound {
    pub fn new(cfg: NaiveOutboundConfig) -> io::Result<Self> {
        Self::new_with_dns(cfg, None)
    }

    pub fn new_with_dns(
        cfg: NaiveOutboundConfig,
        dns: Option<Arc<FakeIpDnsEngine>>,
    ) -> io::Result<Self> {
        if cfg.ech.is_some() && cfg.protocol == NaiveProtocol::Http {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ECH is only supported for NaiveProxy https and quic protocols",
            ));
        }
        if let Some(ref ech) = cfg.ech
            && let Some(ref static_cfg) = ech.static_config_list
        {
            crate::crypto::tls::validate_ech_config_list(static_cfg)?;
        }
        if !matches!(cfg.udp_over_tcp_version, 1 | 2) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "unsupported NaiveProxy udp-over-tcp-version {} (expected 1 or 2)",
                    cfg.udp_over_tcp_version
                ),
            ));
        }

        let custom_ca_der = match cfg.custom_ca_pem.as_deref().map(str::trim) {
            Some(pem) if !pem.is_empty() => Some(crate::crypto::tls::parse_pem_certificates(pem)?),
            _ => None,
        };

        let basic_auth_header = match (
            cfg.username.as_deref().filter(|u| !u.is_empty()),
            cfg.password.as_deref().filter(|p| !p.is_empty()),
        ) {
            (Some(u), p) => {
                let token = BASE64_STANDARD.encode(format!("{u}:{}", p.unwrap_or("")));
                Some(format!("Basic {token}"))
            }
            (None, Some(p)) => {
                let token = BASE64_STANDARD.encode(format!(":{p}"));
                Some(format!("Basic {token}"))
            }
            (None, None) => None,
        };

        let sni = cfg
            .sni
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(cfg.server.as_str())
            .to_string();

        let effective_idle = if cfg.idle_timeout.is_zero() {
            Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS)
        } else {
            cfg.idle_timeout
        };
        let effective_tunnel = if cfg.tunnel_timeout.is_zero() {
            Duration::from_secs(DEFAULT_TUNNEL_TIMEOUT_SECS)
        } else {
            cfg.tunnel_timeout
        };
        let concurrency = cfg.insecure_concurrency.clamp(1, 16);
        let ech_resolver = cfg.ech.clone().map(|e| Arc::new(NaiveEchResolver::new(e)));

        let backend = match cfg.protocol {
            NaiveProtocol::Https => NaivePoolBackend::Https(H2TunnelPool::new(H2PoolSettings {
                server: cfg.server.clone(),
                port: cfg.port,
                sni,
                skip_cert_verify: cfg.skip_cert_verify,
                custom_ca_der,
                extra_ca_der: cfg.extra_ca_der.clone(),
                alpn: cfg.alpn.clone(),
                basic_auth_header,
                padding: cfg.padding,
                extra_headers: cfg.extra_headers.clone(),
                idle_timeout: effective_idle,
                tunnel_timeout: effective_tunnel,
                concurrency,
                ech: ech_resolver,
                dns: dns.clone(),
            })),
            NaiveProtocol::Quic => NaivePoolBackend::Quic(H3TunnelPool::new(H3PoolSettings {
                server: cfg.server.clone(),
                port: cfg.port,
                sni,
                skip_cert_verify: cfg.skip_cert_verify,
                custom_ca_der,
                extra_ca_der: cfg.extra_ca_der.clone(),
                alpn: cfg.alpn.clone(),
                congestion: cfg.congestion,
                basic_auth_header,
                padding: cfg.padding,
                extra_headers: cfg.extra_headers.clone(),
                idle_timeout: effective_idle,
                tunnel_timeout: effective_tunnel,
                concurrency,
                ech: ech_resolver,
                dns: dns.clone(),
            })),
            NaiveProtocol::Http => NaivePoolBackend::Http {
                basic_auth_header,
                low_power: Arc::new(AtomicBool::new(false)),
            },
        };

        Ok(Self { cfg, backend, dns })
    }
}

#[async_trait]
impl OutboundHandler for NaiveOutbound {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn protocol(&self) -> &'static str {
        match self.cfg.protocol {
            NaiveProtocol::Https => "Naive",
            NaiveProtocol::Quic => "Naive+QUIC",
            NaiveProtocol::Http => "Naive+HTTP",
        }
    }

    fn remote_endpoint(&self, _target: &TargetAddr) -> String {
        format!("{}:{}", self.cfg.server, self.cfg.port)
    }

    fn udp_supported(&self) -> bool {
        self.cfg.udp && self.cfg.udp_over_tcp
    }

    fn on_network_change(&self) -> usize {
        match &self.backend {
            NaivePoolBackend::Https(pool) => pool.on_network_change(),
            NaivePoolBackend::Quic(pool) => pool.on_network_change(),
            NaivePoolBackend::Http { .. } => 0,
        }
    }

    fn set_low_power_mode(&self, enabled: bool) {
        match &self.backend {
            NaivePoolBackend::Https(pool) => pool.set_low_power_mode(enabled),
            NaivePoolBackend::Quic(pool) => pool.set_low_power_mode(enabled),
            NaivePoolBackend::Http { low_power, .. } => {
                low_power.store(enabled, Ordering::Release);
            }
        }
    }

    async fn preconnect(&self, target_sessions: usize) -> io::Result<()> {
        if target_sessions == 0 {
            return Ok(());
        }
        match &self.backend {
            NaivePoolBackend::Https(pool) => pool.preconnect(target_sessions).await,
            NaivePoolBackend::Quic(pool) => pool.preconnect(target_sessions).await,
            NaivePoolBackend::Http { .. } => {
                if let Some(dns) = &self.dns {
                    dns.prewarm_proxy_server_ips(&self.cfg.server)
                        .await
                        .map_err(|e| e.into_io())?;
                }
                Ok(())
            }
        }
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> io::Result<BoxedStream> {
        match &self.backend {
            NaivePoolBackend::Https(pool) => pool.open_connect_stream(target).await,
            NaivePoolBackend::Quic(pool) => pool.open_connect_stream(target).await,
            NaivePoolBackend::Http {
                basic_auth_header,
                low_power,
            } => {
                let tcp = protected_tcp_connect_host_with_dns(
                    &self.cfg.server,
                    self.cfg.port,
                    self.dns.as_deref(),
                )
                .await?;
                let effective_idle = if self.cfg.idle_timeout.is_zero() {
                    Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS)
                } else {
                    self.cfg.idle_timeout
                };
                perform_http1_naive_connect(
                    tcp,
                    target,
                    basic_auth_header.as_deref(),
                    self.cfg.padding,
                    &self.cfg.extra_headers,
                    effective_idle,
                    Arc::new(AtomicBool::new(false)),
                    Arc::clone(low_power),
                )
                .await
            }
        }
    }

    async fn open_udp_session(&self) -> io::Result<Box<dyn OutboundUdpSession>> {
        if !self.udp_supported() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "UDP over TCP is disabled on this NaiveProxy outbound",
            ));
        }
        if self.cfg.udp_over_tcp_version == 1 {
            let uot_target = TargetAddr::new_domain(UOT_V1_SP_MAGIC_DOMAIN, 0)?;
            let stream = self.connect_tcp(&uot_target).await?;
            // UoT v1 has no `isConnect` preamble header; packets start immediately as
            // `[uot_addr + u16be len + payload]`, matching `AnyTlsUdpSession::new_pre_initialized`.
            Ok(Box::new(AnyTlsUdpSession::new_pre_initialized(stream)))
        } else {
            let uot_target = TargetAddr::new_domain(UOT_V2_MAGIC_DOMAIN, 0)?;
            let mut stream = self.connect_tcp(&uot_target).await?;
            let dummy = TargetAddr::new_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            let mut hdr = BytesMut::with_capacity(8);
            encode_uot_v2_request(false, &dummy, &mut hdr)?;
            stream.write_all(&hdr).await?;
            stream.flush().await?;
            Ok(Box::new(AnyTlsUdpSession::new_pre_initialized(stream)))
        }
    }
}

/// Filter user-supplied `extra-headers`, blocking CRLF injection, pseudo-headers,
/// and reserved headers controlled by the NaiveProxy transport.
pub(crate) fn sanitize_extra_headers(headers: &HashMap<String, String>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in headers {
        let kc = k.trim();
        let vc = v.trim();
        if kc.is_empty()
            || kc.starts_with(':')
            || kc.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
            || vc.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
            || kc.eq_ignore_ascii_case("host")
            || kc.eq_ignore_ascii_case("proxy-authorization")
            || kc.eq_ignore_ascii_case(PADDING_HEADER)
            || kc.eq_ignore_ascii_case(PADDING_TYPE_REQUEST_HEADER)
        {
            continue;
        }
        out.push((kc.to_string(), vc.to_string()));
    }
    out
}

pub(crate) fn padding_stream_wrap<S: AsyncStream + 'static>(
    stream: S,
    negotiated: PaddingType,
    is_server: bool,
) -> BoxedStream {
    match negotiated {
        PaddingType::Variant1 => Box::new(NaiveVariant1Stream::new(stream, is_server)),
        PaddingType::None => Box::new(stream),
    }
}

/// Wrapper enforcing per-stream idle timeouts (`idle_timeout`, shortened to `idle_timeout / 10`
/// with a 5s floor when its parent multiplexed tunnel is retired or device enters low-power mode).
pub struct IdleTimeoutStream<S> {
    inner: S,
    idle_timeout: Duration,
    retired: Arc<AtomicBool>,
    low_power: Arc<AtomicBool>,
    last_activity: Mutex<Instant>,
}

impl<S> IdleTimeoutStream<S> {
    pub fn new(
        inner: S,
        idle_timeout: Duration,
        retired: Arc<AtomicBool>,
        low_power: Arc<AtomicBool>,
    ) -> Self {
        Self {
            inner,
            idle_timeout,
            retired,
            low_power,
            last_activity: Mutex::new(Instant::now()),
        }
    }

    fn effective_limit(&self) -> Duration {
        if self.retired.load(Ordering::Acquire) || self.low_power.load(Ordering::Acquire) {
            (self.idle_timeout / 10).max(Duration::from_secs(5))
        } else {
            self.idle_timeout
        }
    }

    fn check_expired(&self) -> io::Result<()> {
        let elapsed = self.last_activity.lock().elapsed();
        let limit = self.effective_limit();
        if elapsed >= limit {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "NaiveProxy tunnel stream idle timeout exceeded ({}s)",
                    limit.as_secs()
                ),
            ));
        }
        Ok(())
    }

    fn touch(&self) {
        *self.last_activity.lock() = Instant::now();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for IdleTimeoutStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Err(e) = self.check_expired() {
            return Poll::Ready(Err(e));
        }
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll
            && buf.filled().len() > before
        {
            self.touch();
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for IdleTimeoutStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Err(e) = self.check_expired() {
            return Poll::Ready(Err(e));
        }
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll
            && *n > 0
        {
            self.touch();
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct PrefixedStream<S> {
    prefix: BytesMut,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = buf.remaining().min(self.prefix.len());
            buf.put_slice(&self.prefix.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn perform_http1_naive_connect<S: AsyncStream + 'static>(
    mut stream: S,
    target: &TargetAddr,
    basic_auth_header: Option<&str>,
    _padding: bool,
    extra_headers: &HashMap<String, String>,
    idle_timeout: Duration,
    retired: Arc<AtomicBool>,
    low_power: Arc<AtomicBool>,
) -> io::Result<BoxedStream> {
    let authority = target.to_string();
    if authority.is_empty()
        || authority.bytes().any(|b| {
            b <= 0x1f || b == 0x7f || b.is_ascii_whitespace() || matches!(b, b'/' | b'\\' | b'@')
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid target authority for NaiveProxy HTTP/1.1 CONNECT",
        ));
    }

    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = basic_auth_header {
        req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    let mut has_ua = false;
    for (k, v) in sanitize_extra_headers(extra_headers) {
        if k.eq_ignore_ascii_case("user-agent") {
            has_ua = true;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_ua {
        req.push_str(&format!("User-Agent: {DEFAULT_NAIVE_USER_AGENT}\r\n"));
    }
    // HTTP/1.1 CONNECT in Caddy `forwardproxy` (`serveHijack`) ALWAYS runs unpadded even when
    // the server echoes a `Padding` response header, so omit `Padding` negotiation and Variant1
    // framing on H1.1 tunnels (matching Chromium/NaiveProxy `HttpProxyClientSocket`).
    req.push_str("\r\n");

    let (mut resp_buf, hdr_end) = with_handshake_timeout("Naive HTTP/1.1 CONNECT", async {
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;
        let mut resp_buf = BytesMut::with_capacity(512);
        let mut tmp = [0u8; 512];
        let hdr_end = loop {
            if let Some(end) = find_header_end(&resp_buf) {
                break end;
            }
            if resp_buf.len() >= 16 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "NaiveProxy HTTP/1.1 CONNECT response exceeded 16 KiB",
                ));
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before NaiveProxy HTTP/1.1 CONNECT response",
                ));
            }
            resp_buf.extend_from_slice(&tmp[..n]);
        };
        Ok((resp_buf, hdr_end))
    })
    .await?;

    let header_bytes = resp_buf.split_to(hdr_end);
    let head_text = std::str::from_utf8(&header_bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid UTF-8 in NaiveProxy HTTP/1.1 CONNECT response",
        )
    })?;
    let mut lines = head_text.lines();
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        let kind = if status_code == 407 {
            io::ErrorKind::PermissionDenied
        } else {
            io::ErrorKind::ConnectionRefused
        };
        return Err(io::Error::new(
            kind,
            format!("NaiveProxy HTTP/1.1 CONNECT rejected with status {status_code}"),
        ));
    }

    let base_stream: BoxedStream = if resp_buf.is_empty() {
        Box::new(stream)
    } else {
        Box::new(PrefixedStream {
            prefix: resp_buf,
            inner: stream,
        })
    };
    let timed = IdleTimeoutStream::new(base_stream, idle_timeout, retired, low_power);
    Ok(Box::new(timed))
}
