use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    pin::Pin,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use bytes::{BufMut, Bytes, BytesMut};
use http::{HeaderName, HeaderValue, Method, Response, StatusCode};
use parking_lot::Mutex;
use quinn::{Endpoint, RecvStream, SendStream};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpListener,
    sync::watch,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

use crate::{
    addr::{HostName, TargetAddr},
    outbound::{
        AsyncStream, BoxedStream, DirectOutbound, OutboundHandler,
        anytls::uot::{
            UOT_V1_MAGIC_DOMAIN, UOT_V1_SP_MAGIC_DOMAIN, UOT_V2_MAGIC_DOMAIN, encode_uot_addr,
            read_uot_addr, read_uot_v2_request,
        },
        hysteria2::h3_auth::{
            H3_FRAME_HEADERS, build_h3_control_stream_init, encode_qpack_literal_header,
            encode_qpack_static_name_ref, read_h3_headers_frame,
        },
        naive::{
            NaiveProtocol, PrefixedStream, find_header_end,
            h3_tunnel::H3DataStream,
            padding::{
                PADDING_HEADER, PADDING_TYPE_REPLY_HEADER, PaddingType,
                generate_padding_header_value, parse_request_padding_headers,
            },
            padding_stream_wrap,
        },
        quic_common::{
            QuicCongestionControl, build_quinn_server_config, build_quinn_transport_config,
            encode_quic_varint,
        },
    },
};

const MAX_RECORDED_HEADER_SETS: usize = 64;

#[derive(Default)]
pub struct NaiveServerTelemetry {
    pub h2_connections: AtomicUsize,
    pub h3_connections: AtomicUsize,
    pub http1_connections: AtomicUsize,
    pub connect_requests: AtomicUsize,
    pub auth_failures: AtomicUsize,
    recorded_headers: Mutex<VecDeque<Vec<(String, String)>>>,
}

impl NaiveServerTelemetry {
    pub fn record_headers(&self, headers: Vec<(String, String)>) {
        let mut guard = self.recorded_headers.lock();
        if guard.len() >= MAX_RECORDED_HEADER_SETS {
            guard.pop_front();
        }
        guard.push_back(headers);
    }

    pub fn recorded_headers(&self) -> Vec<Vec<(String, String)>> {
        self.recorded_headers.lock().iter().cloned().collect()
    }
}

#[derive(Clone)]
pub struct NaiveServerConfig {
    pub protocol: NaiveProtocol,
    pub username: Option<String>,
    pub password: Option<String>,
    pub tls_server_config: Option<Arc<rustls::ServerConfig>>,
    pub enable_padding: bool,
    /// When `false`, mimics Caddy `forwardproxy` which omits `Padding-Type-Reply` and only
    /// returns the `Padding` header on `200` replies.
    pub send_padding_type_reply: bool,
    pub allow_udp_over_tcp: bool,
}

impl NaiveServerConfig {
    pub fn new(protocol: NaiveProtocol) -> Self {
        Self {
            protocol,
            username: None,
            password: None,
            tls_server_config: None,
            enable_padding: true,
            send_padding_type_reply: true,
            allow_udp_over_tcp: true,
        }
    }

    fn expected_auth_header(&self) -> Option<String> {
        match (
            self.username.as_deref().filter(|u| !u.is_empty()),
            self.password.as_deref().filter(|p| !p.is_empty()),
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
        }
    }
}

struct SharedServerState {
    expected_auth: Option<String>,
    enable_padding: bool,
    send_padding_type_reply: bool,
    allow_udp_over_tcp: bool,
    telemetry: Arc<NaiveServerTelemetry>,
}

impl SharedServerState {
    fn check_auth<'a, I>(&self, headers: I) -> bool
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let Some(expected) = &self.expected_auth else {
            return true;
        };
        headers.into_iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("proxy-authorization") && constant_time_eq(v.trim(), expected)
        })
    }

    fn negotiate_padding<'a, I>(&self, headers: I) -> PaddingType
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        if !self.enable_padding {
            return PaddingType::None;
        }
        parse_request_padding_headers(headers).unwrap_or(PaddingType::None)
    }
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Spawn a clean-room NaiveProxy test/loopback server supporting HTTPS (HTTP/2 + HTTP/1.1 ALPN),
/// QUIC (HTTP/3 over Quinn), or plaintext HTTP/1.1, with Variant1 padding and UoT v1/v2.
pub async fn spawn_naive_server(
    cfg: NaiveServerConfig,
    shutdown: watch::Receiver<bool>,
) -> io::Result<(SocketAddr, Arc<NaiveServerTelemetry>, JoinHandle<()>)> {
    let telemetry = Arc::new(NaiveServerTelemetry::default());
    let state = Arc::new(SharedServerState {
        expected_auth: cfg.expected_auth_header(),
        enable_padding: cfg.enable_padding,
        send_padding_type_reply: cfg.send_padding_type_reply,
        allow_udp_over_tcp: cfg.allow_udp_over_tcp,
        telemetry: Arc::clone(&telemetry),
    });

    match cfg.protocol {
        NaiveProtocol::Https => {
            let tls_cfg = cfg.tls_server_config.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "NaiveProxy HTTPS server requires tls_server_config",
                )
            })?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let acceptor = TlsAcceptor::from(tls_cfg);
            let task = tokio::spawn(run_https_server(listener, acceptor, state, shutdown));
            Ok((addr, telemetry, task))
        }
        NaiveProtocol::Http => {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let task = tokio::spawn(run_http1_server(listener, state, shutdown));
            Ok((addr, telemetry, task))
        }
        NaiveProtocol::Quic => {
            let tls_cfg = cfg.tls_server_config.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "NaiveProxy QUIC server requires tls_server_config",
                )
            })?;
            let transport = build_quinn_transport_config(
                QuicCongestionControl::Bbr,
                Some(Duration::from_secs(10)),
                Duration::from_secs(30),
                false,
            );
            let server_cfg = build_quinn_server_config(tls_cfg, transport)?;
            let bind_addr: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
            let endpoint = Endpoint::server(server_cfg, bind_addr)?;
            let addr = endpoint.local_addr()?;
            let task = tokio::spawn(run_quic_server(endpoint, state, shutdown));
            Ok((addr, telemetry, task))
        }
    }
}

async fn run_https_server(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    state: Arc<SharedServerState>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((tcp, _peer)) = accepted else {
                    break;
                };
                let _ = tcp.set_nodelay(true);
                let acceptor = acceptor.clone();
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let is_h1 = tls
                        .get_ref()
                        .1
                        .alpn_protocol()
                        .is_some_and(|p| p == b"http/1.1");
                    if is_h1 {
                        state.telemetry.http1_connections.fetch_add(1, Ordering::Relaxed);
                        let _ = handle_http1_connect(tls, state).await;
                    } else {
                        state.telemetry.h2_connections.fetch_add(1, Ordering::Relaxed);
                        let _ = handle_h2_connection(tls, state).await;
                    }
                });
            }
        }
    }
}

async fn run_http1_server(
    listener: TcpListener,
    state: Arc<SharedServerState>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((tcp, _peer)) = accepted else {
                    break;
                };
                let _ = tcp.set_nodelay(true);
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    state.telemetry.http1_connections.fetch_add(1, Ordering::Relaxed);
                    let _ = handle_http1_connect(tcp, state).await;
                });
            }
        }
    }
}

async fn run_quic_server(
    endpoint: Endpoint,
    state: Arc<SharedServerState>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    endpoint.close(0u32.into(), b"shutdown");
                    break;
                }
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    state.telemetry.h3_connections.fetch_add(1, Ordering::Relaxed);
                    let _ = handle_h3_connection(conn, state).await;
                });
            }
        }
    }
}

struct H2ServerStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    pending_in: Bytes,
    eof: bool,
}

impl AsyncRead for H2ServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 || self.eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.pending_in.is_empty() {
                let n = buf.remaining().min(self.pending_in.len());
                buf.put_slice(&self.pending_in.split_to(n));
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.recv).poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        let _ = self.recv.flow_control().release_capacity(chunk.len());
                        self.pending_in = chunk;
                    }
                }
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("Naive H2 server read error: {err}"),
                    )));
                }
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for H2ServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let want = buf.len().min(16 * 1024);
        self.send.reserve_capacity(want);
        match self.send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(cap))) => {
                let n = cap.min(buf.len());
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                e.to_string(),
            ))),
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Naive H2 server send stream closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

async fn handle_h2_connection<S>(io: S, state: Arc<SharedServerState>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut conn = h2::server::handshake(io)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    while let Some(res) = conn.accept().await {
        let Ok((req, mut respond)) = res else {
            break;
        };
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            state
                .telemetry
                .connect_requests
                .fetch_add(1, Ordering::Relaxed);
            let mut hdrs: Vec<(String, String)> = Vec::new();
            for (k, v) in req.headers() {
                if let Ok(vs) = v.to_str() {
                    hdrs.push((k.as_str().to_ascii_lowercase(), vs.to_string()));
                }
            }
            state.telemetry.record_headers(hdrs.clone());

            if req.method() != Method::CONNECT {
                if let Ok(resp) = Response::builder()
                    .status(StatusCode::METHOD_NOT_ALLOWED)
                    .body(())
                {
                    let _ = respond.send_response(resp, true);
                }
                return;
            }
            if !state.check_auth(hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str()))) {
                state
                    .telemetry
                    .auth_failures
                    .fetch_add(1, Ordering::Relaxed);
                if let Ok(resp) = Response::builder()
                    .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                    .header("proxy-authenticate", "Basic realm=\"naive\"")
                    .body(())
                {
                    let _ = respond.send_response(resp, true);
                }
                return;
            }

            let authority = req
                .uri()
                .authority()
                .map(|a| a.as_str().to_string())
                .or_else(|| {
                    hdrs.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                        .map(|(_, v)| v.clone())
                });
            let Some(target) = authority.and_then(|a| TargetAddr::from_str(&a).ok()) else {
                if let Ok(resp) = Response::builder().status(StatusCode::BAD_REQUEST).body(()) {
                    let _ = respond.send_response(resp, true);
                }
                return;
            };

            let negotiated =
                state.negotiate_padding(hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str())));
            let mut builder = Response::builder().status(StatusCode::OK);
            if negotiated == PaddingType::Variant1 {
                let pad_val = generate_padding_header_value(30, 61);
                if let Ok(mut hv) = HeaderValue::from_str(&pad_val) {
                    hv.set_sensitive(true);
                    builder = builder.header(HeaderName::from_static(PADDING_HEADER), hv);
                }
                if state.send_padding_type_reply {
                    builder = builder.header(
                        HeaderName::from_static(PADDING_TYPE_REPLY_HEADER),
                        HeaderValue::from_static("1"),
                    );
                }
            }
            let Ok(resp) = builder.body(()) else {
                return;
            };
            let Ok(send) = respond.send_response(resp, false) else {
                return;
            };
            let stream = H2ServerStream {
                send,
                recv: req.into_body(),
                pending_in: Bytes::new(),
                eof: false,
            };
            let wrapped = padding_stream_wrap(stream, negotiated, true);
            let _ = serve_naive_tunnel_target(target, wrapped, state.allow_udp_over_tcp).await;
        });
    }
    Ok(())
}

async fn handle_http1_connect<S>(mut stream: S, state: Arc<SharedServerState>) -> io::Result<()>
where
    S: AsyncStream + 'static,
{
    let mut buf = BytesMut::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let hdr_end = loop {
        if let Some(end) = find_header_end(&buf) {
            break end;
        }
        if buf.len() >= 16 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/1.1 request headers exceeded 16 KiB",
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = buf.split_to(hdr_end);
    let head_str = std::str::from_utf8(&head)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 headers"))?;
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target_str = parts.next().unwrap_or("");
    state
        .telemetry
        .connect_requests
        .fetch_add(1, Ordering::Relaxed);

    let hdrs: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    state.telemetry.record_headers(hdrs.clone());

    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = stream
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    }
    if !state.check_auth(hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str()))) {
        state
            .telemetry
            .auth_failures
            .fetch_add(1, Ordering::Relaxed);
        let _ = stream
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"naive\"\r\nContent-Length: 0\r\n\r\n",
            )
            .await;
        return Ok(());
    }
    let Ok(target) = TargetAddr::from_str(target_str) else {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    };

    let mut resp = String::from("HTTP/1.1 200 Connection Established\r\n");
    if state.enable_padding {
        // Mirror Caddy `forwardproxy` (`serveHijack`): include a `Padding` response header on
        // H1.1 CONNECT replies while keeping the hijacked tunnel stream unpadded.
        let pad_val = generate_padding_header_value(30, 61);
        resp.push_str(&format!("Padding: {pad_val}\r\n"));
    }
    resp.push_str("\r\n");
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;

    let base: BoxedStream = if buf.is_empty() {
        Box::new(stream)
    } else {
        Box::new(PrefixedStream {
            prefix: buf,
            inner: stream,
        })
    };
    serve_naive_tunnel_target(target, base, state.allow_udp_over_tcp).await
}

fn build_h3_response_headers_frame(
    status: u16,
    negotiated: PaddingType,
    send_padding_type_reply: bool,
) -> io::Result<BytesMut> {
    let mut qpack = BytesMut::with_capacity(160);
    qpack.put_u8(0x00);
    qpack.put_u8(0x00);
    encode_qpack_static_name_ref(24, &status.to_string(), &mut qpack);
    if status == 407 {
        encode_qpack_literal_header("proxy-authenticate", "Basic realm=\"naive\"", &mut qpack);
    } else if status == 200 && negotiated == PaddingType::Variant1 {
        let pad = generate_padding_header_value(30, 61);
        encode_qpack_literal_header(PADDING_HEADER, &pad, &mut qpack);
        if send_padding_type_reply {
            encode_qpack_literal_header(PADDING_TYPE_REPLY_HEADER, "1", &mut qpack);
        }
    }
    let mut frame = BytesMut::with_capacity(8 + qpack.len());
    encode_quic_varint(H3_FRAME_HEADERS, &mut frame)?;
    encode_quic_varint(qpack.len() as u64, &mut frame)?;
    frame.extend_from_slice(&qpack);
    Ok(frame)
}

async fn handle_h3_connection(
    conn: quinn::Connection,
    state: Arc<SharedServerState>,
) -> io::Result<()> {
    // Keep server HTTP/3 control stream open for connection lifetime (`H3_CLOSED_CRITICAL_STREAM`).
    let mut control_send = conn.open_uni().await.map_err(io::Error::other)?;
    let init = build_h3_control_stream_init();
    control_send
        .write_all(&init)
        .await
        .map_err(io::Error::other)?;

    let uni_conn = conn.clone();
    tokio::spawn(async move {
        while let Ok(mut recv) = uni_conn.accept_uni().await {
            tokio::spawn(async move {
                let mut sink = [0u8; 512];
                while let Ok(Some(_)) = recv.read(&mut sink).await {}
            });
        }
    });

    while let Ok((send, recv)) = conn.accept_bi().await {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = handle_h3_stream(send, recv, state).await;
        });
    }
    drop(control_send);
    Ok(())
}

async fn handle_h3_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    state: Arc<SharedServerState>,
) -> io::Result<()> {
    let hdrs = read_h3_headers_frame(&mut recv).await?;
    state
        .telemetry
        .connect_requests
        .fetch_add(1, Ordering::Relaxed);
    state.telemetry.record_headers(hdrs.clone());

    let method = hdrs
        .iter()
        .find(|(k, _)| k == ":method")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    if !method.eq_ignore_ascii_case("CONNECT") {
        let frame = build_h3_response_headers_frame(405, PaddingType::None, false)?;
        let _ = send.write_all(&frame).await;
        let _ = send.finish();
        return Ok(());
    }
    if !state.check_auth(hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str()))) {
        state
            .telemetry
            .auth_failures
            .fetch_add(1, Ordering::Relaxed);
        let frame = build_h3_response_headers_frame(407, PaddingType::None, false)?;
        let _ = send.write_all(&frame).await;
        let _ = send.finish();
        return Ok(());
    }
    let authority = hdrs
        .iter()
        .find(|(k, _)| k == ":authority")
        .or_else(|| hdrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let Ok(target) = TargetAddr::from_str(authority) else {
        let frame = build_h3_response_headers_frame(400, PaddingType::None, false)?;
        let _ = send.write_all(&frame).await;
        let _ = send.finish();
        return Ok(());
    };

    let negotiated = state.negotiate_padding(hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    let resp_frame =
        build_h3_response_headers_frame(200, negotiated, state.send_padding_type_reply)?;
    send.write_all(&resp_frame)
        .await
        .map_err(io::Error::other)?;

    let h3_stream = H3DataStream::new(send, recv, None);
    let wrapped = padding_stream_wrap(h3_stream, negotiated, true);
    serve_naive_tunnel_target(target, wrapped, state.allow_udp_over_tcp).await
}

async fn serve_naive_tunnel_target(
    target: TargetAddr,
    mut stream: BoxedStream,
    allow_uot: bool,
) -> io::Result<()> {
    if let HostName::Domain(ref domain) = target.host {
        if domain.eq_ignore_ascii_case(UOT_V1_SP_MAGIC_DOMAIN)
            || domain.eq_ignore_ascii_case(UOT_V1_MAGIC_DOMAIN)
        {
            if !allow_uot {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "UoT disabled on NaiveProxy server",
                ));
            }
            return serve_uot_stream(stream, false).await;
        }
        if domain.eq_ignore_ascii_case(UOT_V2_MAGIC_DOMAIN) {
            if !allow_uot {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "UoT disabled on NaiveProxy server",
                ));
            }
            return serve_uot_stream(stream, true).await;
        }
    }

    let mut upstream = DirectOutbound::default().connect_tcp(&target).await?;
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    Ok(())
}

async fn serve_uot_stream(mut stream: BoxedStream, is_v2: bool) -> io::Result<()> {
    let fixed_dest = if is_v2 {
        let (is_connect, dest) = read_uot_v2_request(&mut stream).await?;
        if is_connect { Some(dest) } else { None }
    } else {
        None
    };

    let session: Arc<dyn crate::outbound::OutboundUdpSession> =
        Arc::from(DirectOutbound::default().open_udp_session().await?);
    let (mut rd, mut wr) = tokio::io::split(stream);

    if let Some(dest) = fixed_dest {
        let s_tx = Arc::clone(&session);
        let c2u = tokio::spawn(async move {
            while let Ok(len) = rd.read_u16().await {
                let mut payload = vec![0u8; len as usize];
                if rd.read_exact(&mut payload).await.is_err() {
                    break;
                }
                if s_tx.send_to(&payload, &dest).await.is_err() {
                    break;
                }
            }
        });
        let s_rx = Arc::clone(&session);
        let u2c = tokio::spawn(async move {
            while let Ok((payload, _src)) = s_rx.recv_from().await {
                if payload.len() > u16::MAX as usize {
                    continue;
                }
                let mut frame = BytesMut::with_capacity(2 + payload.len());
                frame.put_u16(payload.len() as u16);
                frame.extend_from_slice(&payload);
                if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                    break;
                }
            }
        });
        tokio::select! {
            _ = c2u => {}
            _ = u2c => {}
        }
        return Ok(());
    }

    let s_tx = Arc::clone(&session);
    let c2u = tokio::spawn(async move {
        loop {
            let Ok(dest) = read_uot_addr(&mut rd).await else {
                break;
            };
            let Ok(len) = rd.read_u16().await else {
                break;
            };
            let mut payload = vec![0u8; len as usize];
            if rd.read_exact(&mut payload).await.is_err() {
                break;
            }
            if s_tx.send_to(&payload, &dest).await.is_err() {
                break;
            }
        }
    });
    let s_rx = Arc::clone(&session);
    let u2c = tokio::spawn(async move {
        while let Ok((payload, src)) = s_rx.recv_from().await {
            if payload.len() > u16::MAX as usize {
                continue;
            }
            let mut frame = BytesMut::with_capacity(32 + payload.len());
            if encode_uot_addr(&src, &mut frame).is_err() {
                break;
            }
            frame.put_u16(payload.len() as u16);
            frame.extend_from_slice(&payload);
            if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                break;
            }
        }
    });
    tokio::select! {
        _ = c2u => {}
        _ = u2c => {}
    }
    Ok(())
}
