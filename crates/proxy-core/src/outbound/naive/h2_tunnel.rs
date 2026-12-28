use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use http::{
    Method, Request, Uri,
    header::{HeaderName, HeaderValue},
};
use rustls::pki_types::CertificateDer;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Mutex as AsyncMutex,
};
use tokio_rustls::TlsConnector;

use crate::{
    addr::TargetAddr,
    dns::FakeIpDnsEngine,
    outbound::{
        BoxedStream,
        naive::{
            DEFAULT_NAIVE_USER_AGENT, IdleTimeoutStream, NaiveEchResolver,
            padding::{
                PADDING_HEADER, PADDING_TYPE_REQUEST_HEADER, PaddingType,
                generate_padding_header_value, parse_padding_headers,
            },
            padding_stream_wrap, sanitize_extra_headers,
        },
        with_handshake_timeout,
    },
    platform::socket_protect::{
        current_protector_epoch, network_generation, protected_tcp_connect_host_with_dns,
    },
};

const H2_STREAM_WINDOW_DESKTOP: u32 = 6 * 1024 * 1024;
const H2_CONN_WINDOW_DESKTOP: u32 = 15 * 1024 * 1024;
const H2_STREAM_WINDOW_MOBILE: u32 = 2 * 1024 * 1024;
const H2_CONN_WINDOW_MOBILE: u32 = 4 * 1024 * 1024;
const H2_MAX_HEADER_LIST_SIZE: u32 = 262_144;
const H2_SEND_CHUNK_CAP: usize = 32 * 1024;

#[cfg(target_os = "android")]
const H2_INITIAL_STREAM_WINDOW: u32 = H2_STREAM_WINDOW_MOBILE;
#[cfg(not(target_os = "android"))]
const H2_INITIAL_STREAM_WINDOW: u32 = H2_STREAM_WINDOW_DESKTOP;

#[cfg(target_os = "android")]
const H2_INITIAL_CONN_WINDOW: u32 = H2_CONN_WINDOW_MOBILE;
#[cfg(not(target_os = "android"))]
const H2_INITIAL_CONN_WINDOW: u32 = H2_CONN_WINDOW_DESKTOP;

#[allow(dead_code)]
const _KEEP_H2_WINDOW_CONSTS: (u32, u32, u32, u32) = (
    H2_STREAM_WINDOW_DESKTOP,
    H2_CONN_WINDOW_DESKTOP,
    H2_STREAM_WINDOW_MOBILE,
    H2_CONN_WINDOW_MOBILE,
);

/// `AsyncRead` + `AsyncWrite` adapter over an established HTTP/2 `CONNECT` tunnel stream.
pub struct H2TunnelStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    recv_buf: BytesMut,
    pending_reserve: Option<usize>,
    eos_sent: bool,
    eof_received: bool,
    _active_guard: ActiveStreamGuard,
}

struct ActiveStreamGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

impl H2TunnelStream {
    fn new(send: h2::SendStream<Bytes>, recv: h2::RecvStream, counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self {
            send,
            recv,
            recv_buf: BytesMut::new(),
            pending_reserve: None,
            eos_sent: false,
            eof_received: false,
            _active_guard: ActiveStreamGuard { counter },
        }
    }
}

impl Drop for H2TunnelStream {
    fn drop(&mut self) {
        if !self.eos_sent {
            self.send.send_reset(h2::Reason::CANCEL);
        }
    }
}

impl AsyncRead for H2TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !self.recv_buf.is_empty() {
            let take = out.remaining().min(self.recv_buf.len());
            out.put_slice(&self.recv_buf.split_to(take));
            return Poll::Ready(Ok(()));
        }

        if self.eof_received {
            return Poll::Ready(Ok(()));
        }

        loop {
            match ready!(self.recv.poll_data(cx)) {
                Some(Ok(chunk)) => {
                    let len = chunk.len();
                    if len == 0 {
                        continue;
                    }
                    let _ = self.recv.flow_control().release_capacity(len);
                    let take = out.remaining().min(len);
                    out.put_slice(&chunk[..take]);
                    if take < len {
                        self.recv_buf.extend_from_slice(&chunk[take..]);
                    }
                    return Poll::Ready(Ok(()));
                }
                Some(Err(err)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("NaiveProxy HTTP/2 read error: {err}"),
                    )));
                }
                None => {
                    self.eof_received = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for H2TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.eos_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "NaiveProxy HTTP/2 stream already closed for writing",
            )));
        }

        let want = buf.len().min(H2_SEND_CHUNK_CAP);
        if self.pending_reserve.is_none() {
            self.send.reserve_capacity(want);
            self.pending_reserve = Some(want);
        }

        match ready!(self.send.poll_capacity(cx)) {
            Some(Ok(cap)) => {
                self.pending_reserve = None;
                let send_len = buf.len().min(cap).min(H2_SEND_CHUNK_CAP);
                if send_len == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..send_len]), false)
                    .map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            format!("NaiveProxy HTTP/2 write error: {e}"),
                        )
                    })?;
                Poll::Ready(Ok(send_len))
            }
            Some(Err(err)) => {
                self.pending_reserve = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("NaiveProxy HTTP/2 capacity error: {err}"),
                )))
            }
            None => {
                self.pending_reserve = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "NaiveProxy HTTP/2 stream closed",
                )))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.eos_sent {
            self.eos_sent = true;
            let _ = self.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

struct PooledH2Slot {
    send_req: h2::client::SendRequest<Bytes>,
    created_at: Instant,
    pre_epoch: (u64, u64),
    retired: Arc<AtomicBool>,
    active_streams: Arc<AtomicUsize>,
    driver: tokio::task::JoinHandle<()>,
}

impl PooledH2Slot {
    fn is_usable(&self, tunnel_timeout: Duration) -> bool {
        !self.retired.load(Ordering::Acquire)
            && self.pre_epoch == (current_protector_epoch(), network_generation())
            && self.created_at.elapsed() < tunnel_timeout
    }

    fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }

    fn abort_now(&self) {
        self.retired.store(true, Ordering::Release);
        self.driver.abort();
    }
}

#[derive(Clone)]
pub struct H2PoolSettings {
    pub server: String,
    pub port: u16,
    pub sni: String,
    pub skip_cert_verify: bool,
    pub custom_ca_der: Option<Vec<CertificateDer<'static>>>,
    pub extra_ca_der: Vec<CertificateDer<'static>>,
    pub alpn: Vec<Vec<u8>>,
    pub basic_auth_header: Option<String>,
    pub padding: bool,
    pub extra_headers: HashMap<String, String>,
    pub idle_timeout: Duration,
    pub tunnel_timeout: Duration,
    pub concurrency: usize,
    pub ech: Option<Arc<NaiveEchResolver>>,
    pub dns: Option<Arc<FakeIpDnsEngine>>,
}

pub struct H2TunnelPool {
    settings: H2PoolSettings,
    slots: Vec<Arc<AsyncMutex<Option<PooledH2Slot>>>>,
    rr_cursor: AtomicUsize,
    low_power: Arc<AtomicBool>,
}

impl H2TunnelPool {
    pub fn new(settings: H2PoolSettings) -> Self {
        let count = settings.concurrency.clamp(1, 16);
        let slots = (0..count)
            .map(|_| Arc::new(AsyncMutex::new(None)))
            .collect();
        Self {
            settings,
            slots,
            rr_cursor: AtomicUsize::new(0),
            low_power: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn set_low_power_mode(&self, enabled: bool) {
        self.low_power.store(enabled, Ordering::Release);
    }

    pub fn on_network_change(&self) -> usize {
        let mut closed = 0usize;
        for slot in &self.slots {
            if let Ok(mut guard) = slot.try_lock()
                && let Some(old) = guard.take()
            {
                old.abort_now();
                closed += 1;
            }
        }
        closed
    }

    fn effective_alpn(&self) -> Vec<Vec<u8>> {
        if self.settings.alpn.is_empty() {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            self.settings.alpn.clone()
        }
    }

    async fn dial_tls_and_alpn(
        &self,
    ) -> io::Result<(
        tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
        (u64, u64),
    )> {
        let ech_bytes = match &self.settings.ech {
            Some(resolver) => Some(
                resolver
                    .resolve_ech_config_list(self.settings.dns.as_deref())
                    .await?,
            ),
            None => None,
        };
        let tls_cfg = crate::crypto::tls::build_naive_tls_client_config(
            self.settings.skip_cert_verify,
            self.settings.custom_ca_der.as_deref(),
            &self.settings.extra_ca_der,
            &self.effective_alpn(),
            ech_bytes.as_deref(),
            false,
        )?;
        let connector = TlsConnector::from(tls_cfg);
        let pre_epoch = (current_protector_epoch(), network_generation());
        let tcp = protected_tcp_connect_host_with_dns(
            &self.settings.server,
            self.settings.port,
            self.settings.dns.as_deref(),
        )
        .await?;
        let sni = crate::crypto::tls::parse_server_name(&self.settings.sni)?;
        let tls = with_handshake_timeout("Naive HTTPS TLS handshake", connector.connect(sni, tcp))
            .await?;
        Ok((tls, pre_epoch))
    }

    async fn open_fresh_h2_or_h1(&self, target: &TargetAddr) -> io::Result<EitherH2OrH1> {
        let (tls, pre_epoch) = self.dial_tls_and_alpn().await?;
        let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
        if !is_h2 {
            // Clean HTTP/1.1 CONNECT fallback on the exact same TLS connection.
            let stream = super::perform_http1_naive_connect(
                tls,
                target,
                self.settings.basic_auth_header.as_deref(),
                self.settings.padding,
                &self.settings.extra_headers,
                self.settings.idle_timeout,
                Arc::new(AtomicBool::new(false)),
                Arc::clone(&self.low_power),
            )
            .await?;
            return Ok(EitherH2OrH1::ReadyStream(stream));
        }

        let mut builder = h2::client::Builder::new();
        builder
            .enable_push(false)
            .initial_window_size(H2_INITIAL_STREAM_WINDOW)
            .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
            .max_header_list_size(H2_MAX_HEADER_LIST_SIZE);

        let (send_req, connection) = with_handshake_timeout("Naive HTTP/2 handshake", async {
            builder.handshake(tls).await.map_err(|e| {
                io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("NaiveProxy HTTP/2 handshake failed: {e}"),
                )
            })
        })
        .await?;

        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });

        Ok(EitherH2OrH1::NewH2(PooledH2Slot {
            send_req,
            created_at: Instant::now(),
            pre_epoch,
            retired: Arc::new(AtomicBool::new(false)),
            active_streams: Arc::new(AtomicUsize::new(0)),
            driver,
        }))
    }

    pub async fn preconnect(&self, target_sessions: usize) -> io::Result<()> {
        if let Some(dns) = &self.settings.dns {
            dns.prewarm_proxy_server_ips(&self.settings.server)
                .await
                .map_err(|e| e.into_io())?;
        }
        let goal = target_sessions.min(self.slots.len());
        for slot in self.slots.iter().take(goal) {
            let mut guard = slot.lock().await;
            if guard
                .as_ref()
                .is_some_and(|s| s.is_usable(self.settings.tunnel_timeout))
            {
                continue;
            }
            if let Some(old) = guard.take() {
                old.retire();
            }
            let (tls, pre_epoch) = self.dial_tls_and_alpn().await?;
            if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
                return Ok(());
            }
            let mut builder = h2::client::Builder::new();
            builder
                .enable_push(false)
                .initial_window_size(H2_INITIAL_STREAM_WINDOW)
                .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
                .max_header_list_size(H2_MAX_HEADER_LIST_SIZE);
            let (send_req, connection) = with_handshake_timeout("Naive HTTP/2 handshake", async {
                builder.handshake(tls).await.map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("NaiveProxy HTTP/2 handshake failed: {e}"),
                    )
                })
            })
            .await?;
            let driver = tokio::spawn(async move {
                let _ = connection.await;
            });
            *guard = Some(PooledH2Slot {
                send_req,
                created_at: Instant::now(),
                pre_epoch,
                retired: Arc::new(AtomicBool::new(false)),
                active_streams: Arc::new(AtomicUsize::new(0)),
                driver,
            });
        }
        Ok(())
    }

    fn build_connect_request(&self, target: &TargetAddr) -> io::Result<Request<()>> {
        let authority = target.to_string();
        if authority.is_empty()
            || authority.bytes().any(|b| {
                b <= 0x1f
                    || b == 0x7f
                    || b.is_ascii_whitespace()
                    || matches!(b, b'/' | b'\\' | b'@')
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid target authority for NaiveProxy HTTP/2 CONNECT",
            ));
        }
        // RFC 9113 §8.5 / Caddy forwardproxy: CONNECT MUST carry only `:method` and `:authority`
        // (NO `:scheme` and NO `:path` pseudo-headers).
        let uri = Uri::builder()
            .authority(authority.as_str())
            .build()
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid CONNECT authority URI: {e}"),
                )
            })?;
        let mut req = Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .body(())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let headers = req.headers_mut();

        if let Some(auth) = &self.settings.basic_auth_header {
            let mut val = HeaderValue::from_str(auth).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid NaiveProxy basic auth header",
                )
            })?;
            val.set_sensitive(true);
            headers.insert(http::header::PROXY_AUTHORIZATION, val);
        }

        let mut has_ua = false;
        for (k, v) in sanitize_extra_headers(&self.settings.extra_headers) {
            if k.eq_ignore_ascii_case("user-agent") {
                has_ua = true;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(&v),
            ) {
                headers.insert(hn, hv);
            }
        }
        if !has_ua {
            headers.insert(
                http::header::USER_AGENT,
                HeaderValue::from_static(DEFAULT_NAIVE_USER_AGENT),
            );
        }

        if self.settings.padding {
            let pad = generate_padding_header_value(16, 32);
            let mut pv = HeaderValue::from_str(&pad)
                .map_err(|_| io::Error::other("invalid generated padding header"))?;
            pv.set_sensitive(true);
            headers.insert(HeaderName::from_static(PADDING_HEADER), pv);
            headers.insert(
                HeaderName::from_static(PADDING_TYPE_REQUEST_HEADER),
                HeaderValue::from_static("1, 0"),
            );
        }

        Ok(req)
    }

    async fn send_connect_on_handle(
        &self,
        send_req: h2::client::SendRequest<Bytes>,
        active_streams: Arc<AtomicUsize>,
        retired: Arc<AtomicBool>,
        target: &TargetAddr,
    ) -> io::Result<BoxedStream> {
        let mut ready_send = send_req.ready().await.map_err(|e| {
            io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("NaiveProxy HTTP/2 connection closed: {e}"),
            )
        })?;
        let req = self.build_connect_request(target)?;
        let (resp_fut, send_stream) = ready_send.send_request(req, false).map_err(|e| {
            io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("NaiveProxy HTTP/2 CONNECT send failed: {e}"),
            )
        })?;
        let resp = with_handshake_timeout("Naive HTTP/2 CONNECT", async {
            resp_fut.await.map_err(|e| {
                io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("NaiveProxy HTTP/2 CONNECT response failed: {e}"),
                )
            })
        })
        .await?;

        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let kind = if status == 407 {
                io::ErrorKind::PermissionDenied
            } else {
                io::ErrorKind::ConnectionRefused
            };
            return Err(io::Error::new(
                kind,
                format!("NaiveProxy HTTP/2 CONNECT rejected with status {status}"),
            ));
        }

        let negotiated = if self.settings.padding {
            parse_padding_headers(
                resp.headers()
                    .iter()
                    .filter_map(|(k, v)| v.to_str().ok().map(|vs| (k.as_str(), vs))),
            )?
        } else {
            PaddingType::None
        };

        let recv_stream = resp.into_body();
        let raw_stream = H2TunnelStream::new(send_stream, recv_stream, active_streams);
        let timed = IdleTimeoutStream::new(
            raw_stream,
            self.settings.idle_timeout,
            retired,
            Arc::clone(&self.low_power),
        );
        Ok(padding_stream_wrap(timed, negotiated, false))
    }

    pub async fn open_connect_stream(&self, target: &TargetAddr) -> io::Result<BoxedStream> {
        let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % self.slots.len();
        let slot_lock = Arc::clone(&self.slots[idx]);

        let existing = {
            let mut guard = slot_lock.lock().await;
            match guard.as_ref() {
                Some(slot) if slot.is_usable(self.settings.tunnel_timeout) => Some((
                    slot.send_req.clone(),
                    Arc::clone(&slot.active_streams),
                    Arc::clone(&slot.retired),
                )),
                Some(_) => {
                    if let Some(old) = guard.take() {
                        // Existing tunnel expired or network changed: retire it so active streams
                        // finish cleanly with the reduced `idle_timeout / 10` ceiling.
                        old.retire();
                    }
                    None
                }
                None => None,
            }
        };

        let mut tried_reused = false;
        if let Some((send_req, active_streams, retired)) = existing {
            tried_reused = true;
            match self
                .send_connect_on_handle(send_req, active_streams, Arc::clone(&retired), target)
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    return Err(err);
                }
                Err(_) => {
                    let replacement = {
                        let mut guard = slot_lock.lock().await;
                        if guard
                            .as_ref()
                            .is_some_and(|cur| Arc::ptr_eq(&cur.retired, &retired))
                        {
                            if let Some(old) = guard.take() {
                                old.retire();
                            }
                            None
                        } else {
                            guard
                                .as_ref()
                                .filter(|cur| cur.is_usable(self.settings.tunnel_timeout))
                                .map(|cur| {
                                    (
                                        cur.send_req.clone(),
                                        Arc::clone(&cur.active_streams),
                                        Arc::clone(&cur.retired),
                                    )
                                })
                        }
                    };
                    if let Some((rep_send, rep_active, rep_retired)) = replacement
                        && let Ok(stream) = self
                            .send_connect_on_handle(rep_send, rep_active, rep_retired, target)
                            .await
                    {
                        return Ok(stream);
                    }
                }
            }
        }

        match self.open_fresh_h2_or_h1(target).await? {
            EitherH2OrH1::ReadyStream(s) => Ok(s),
            EitherH2OrH1::NewH2(slot) => {
                let res = self
                    .send_connect_on_handle(
                        slot.send_req.clone(),
                        Arc::clone(&slot.active_streams),
                        Arc::clone(&slot.retired),
                        target,
                    )
                    .await;
                if res.is_ok() || tried_reused {
                    let mut guard = slot_lock.lock().await;
                    if let Some(old) = guard.replace(slot) {
                        old.retire();
                    }
                }
                res
            }
        }
    }
}

enum EitherH2OrH1 {
    ReadyStream(BoxedStream),
    NewH2(PooledH2Slot),
}
