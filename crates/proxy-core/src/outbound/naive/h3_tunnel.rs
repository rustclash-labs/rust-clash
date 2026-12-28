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

use bytes::{Buf, BufMut, BytesMut};
use quinn::{RecvStream, SendStream, VarInt};
use rustls::pki_types::CertificateDer;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Mutex as AsyncMutex,
};

use crate::{
    addr::TargetAddr,
    dns::FakeIpDnsEngine,
    outbound::{
        BoxedStream,
        hysteria2::h3_auth::{
            H3_FRAME_DATA, H3_FRAME_HEADERS, build_h3_control_stream_init,
            encode_qpack_literal_header, encode_qpack_static_name_ref, read_h3_headers_frame,
        },
        naive::{
            DEFAULT_NAIVE_USER_AGENT, IdleTimeoutStream, NaiveEchResolver,
            padding::{
                PADDING_HEADER, PADDING_TYPE_REQUEST_HEADER, PaddingType,
                generate_padding_header_value, parse_padding_headers,
            },
            padding_stream_wrap, sanitize_extra_headers,
        },
        quic_common::{
            QuicCongestionControl, QuicSessionLease, QuicWorkLease, build_quinn_transport_config,
            dial_protected_quic_connection, encode_quic_varint,
        },
        with_handshake_timeout,
    },
};

const H3_SEND_FRAME_CAP: usize = 32 * 1024;
const H3_MAX_SKIP_FRAME_LEN: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug)]
enum H3FrameReadState {
    FrameType,
    FrameLen(u64),
    DataBody(usize),
    SkipBody(usize),
}

/// Incremental RFC 9114 HTTP/3 `DATA` frame decoder over a `quinn` bidirectional stream.
/// Also handles trailing `HEADERS` (treated as clean EOF) and unknown/GREASE frames safely.
pub struct H3DataStream {
    send: SendStream,
    recv: RecvStream,
    raw_in: BytesMut,
    read_state: H3FrameReadState,
    eof_received: bool,
    write_buf: BytesMut,
    pending_user_len: usize,
    finished_send: bool,
    _work_lease: Option<QuicWorkLease>,
    _slot_guard: Option<Arc<PooledH3Slot>>,
}

impl H3DataStream {
    pub fn new(send: SendStream, recv: RecvStream, work_lease: Option<QuicWorkLease>) -> Self {
        Self::new_with_slot(send, recv, work_lease, None)
    }

    fn new_with_slot(
        send: SendStream,
        recv: RecvStream,
        work_lease: Option<QuicWorkLease>,
        slot_guard: Option<Arc<PooledH3Slot>>,
    ) -> Self {
        Self {
            send,
            recv,
            raw_in: BytesMut::with_capacity(4096),
            read_state: H3FrameReadState::FrameType,
            eof_received: false,
            write_buf: BytesMut::new(),
            pending_user_len: 0,
            finished_send: false,
            _work_lease: work_lease,
            _slot_guard: slot_guard,
        }
    }

    fn try_decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
        let &first = buf.first()?;
        let len = 1usize << (first >> 6);
        if buf.len() < len {
            return None;
        }
        let mut val = u64::from(first & 0x3f);
        for &b in &buf[1..len] {
            val = (val << 8) | u64::from(b);
        }
        Some((val, len))
    }

    fn consume_raw_into(&mut self, out: &mut ReadBuf<'_>) -> io::Result<usize> {
        let mut emitted = 0usize;
        while !self.raw_in.is_empty() {
            match self.read_state {
                H3FrameReadState::FrameType => {
                    let Some((ftype, used)) = Self::try_decode_varint(&self.raw_in) else {
                        break;
                    };
                    self.raw_in.advance(used);
                    self.read_state = H3FrameReadState::FrameLen(ftype);
                }
                H3FrameReadState::FrameLen(ftype) => {
                    let Some((flen, used)) = Self::try_decode_varint(&self.raw_in) else {
                        break;
                    };
                    self.raw_in.advance(used);
                    if flen > H3_MAX_SKIP_FRAME_LEN as u64 && ftype != H3_FRAME_DATA {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("HTTP/3 frame type 0x{ftype:x} length {flen} exceeds cap"),
                        ));
                    }
                    let frame_len = usize::try_from(flen).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "HTTP/3 frame length overflow")
                    })?;
                    if ftype == H3_FRAME_DATA {
                        if frame_len == 0 {
                            self.read_state = H3FrameReadState::FrameType;
                        } else {
                            self.read_state = H3FrameReadState::DataBody(frame_len);
                        }
                    } else if ftype == H3_FRAME_HEADERS {
                        // Trailing HEADERS terminates the CONNECT tunnel payload stream cleanly.
                        self.eof_received = true;
                        self.raw_in.clear();
                        break;
                    } else if frame_len == 0 {
                        self.read_state = H3FrameReadState::FrameType;
                    } else {
                        self.read_state = H3FrameReadState::SkipBody(frame_len);
                    }
                }
                H3FrameReadState::DataBody(rem) => {
                    if out.remaining() == 0 {
                        break;
                    }
                    let take = rem.min(self.raw_in.len()).min(out.remaining());
                    out.put_slice(&self.raw_in.split_to(take));
                    emitted += take;
                    let left = rem - take;
                    if left == 0 {
                        self.read_state = H3FrameReadState::FrameType;
                    } else {
                        self.read_state = H3FrameReadState::DataBody(left);
                    }
                }
                H3FrameReadState::SkipBody(rem) => {
                    let drop_n = rem.min(self.raw_in.len());
                    self.raw_in.advance(drop_n);
                    let left = rem - drop_n;
                    if left == 0 {
                        self.read_state = H3FrameReadState::FrameType;
                    } else {
                        self.read_state = H3FrameReadState::SkipBody(left);
                    }
                }
            }
        }
        Ok(emitted)
    }

    fn drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            let n = ready!(Pin::new(&mut self.send).poll_write(cx, &self.write_buf))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "NaiveProxy HTTP/3 stream wrote 0 bytes while draining DATA frame",
                )));
            }
            self.write_buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for H3DataStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 || self.eof_received {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.raw_in.is_empty() {
                let emitted = self.consume_raw_into(out)?;
                if emitted > 0 || self.eof_received {
                    return Poll::Ready(Ok(()));
                }
            }

            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut self.recv).poll_read(cx, &mut rbuf))?;
            let filled = rbuf.filled();
            if filled.is_empty() {
                if matches!(self.read_state, H3FrameReadState::FrameType) {
                    self.eof_received = true;
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF mid-frame in NaiveProxy HTTP/3 stream",
                )));
            }
            self.raw_in.extend_from_slice(filled);
        }
    }
}

impl AsyncWrite for H3DataStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.write_buf.is_empty() {
            ready!(self.drain_write_buf(cx))?;
            let consumed = self.pending_user_len;
            self.pending_user_len = 0;
            if consumed > 0 {
                return Poll::Ready(Ok(consumed));
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.finished_send {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "NaiveProxy HTTP/3 stream already finished",
            )));
        }
        let payload_len = buf.len().min(H3_SEND_FRAME_CAP);
        self.write_buf.reserve(10 + payload_len);
        encode_quic_varint(H3_FRAME_DATA, &mut self.write_buf)?;
        encode_quic_varint(payload_len as u64, &mut self.write_buf)?;
        self.write_buf.extend_from_slice(&buf[..payload_len]);
        self.pending_user_len = payload_len;

        ready!(self.drain_write_buf(cx))?;
        let consumed = self.pending_user_len;
        self.pending_user_len = 0;
        Poll::Ready(Ok(consumed))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_buf.is_empty() {
            ready!(self.drain_write_buf(cx))?;
            self.pending_user_len = 0;
        }
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_buf.is_empty() {
            ready!(self.drain_write_buf(cx))?;
            self.pending_user_len = 0;
        }
        if !self.finished_send {
            self.finished_send = true;
            let _ = self.send.finish();
        }
        Poll::Ready(Ok(()))
    }
}

pub fn build_h3_connect_headers_frame(
    target: &TargetAddr,
    basic_auth_header: Option<&str>,
    padding: bool,
    extra_headers: &HashMap<String, String>,
) -> io::Result<BytesMut> {
    let authority = target.to_string();
    let mut qpack = BytesMut::with_capacity(256);
    qpack.put_u8(0x00); // Required Insert Count = 0
    qpack.put_u8(0x00); // Delta Base = 0
    qpack.put_u8(0xcf); // Indexed static table 15 => `:method: CONNECT`
    encode_qpack_static_name_ref(0, &authority, &mut qpack); // `:authority` (static index 0)

    if let Some(auth) = basic_auth_header {
        encode_qpack_literal_header("proxy-authorization", auth, &mut qpack);
    }

    let mut has_ua = false;
    for (k, v) in sanitize_extra_headers(extra_headers) {
        if k.eq_ignore_ascii_case("user-agent") {
            has_ua = true;
        }
        encode_qpack_literal_header(&k.to_ascii_lowercase(), &v, &mut qpack);
    }
    if !has_ua {
        encode_qpack_static_name_ref(95, DEFAULT_NAIVE_USER_AGENT, &mut qpack);
    }

    if padding {
        let pad = generate_padding_header_value(16, 32);
        encode_qpack_literal_header(PADDING_HEADER, &pad, &mut qpack);
        encode_qpack_literal_header(PADDING_TYPE_REQUEST_HEADER, "1, 0", &mut qpack);
    }

    let mut frame = BytesMut::with_capacity(10 + qpack.len());
    encode_quic_varint(H3_FRAME_HEADERS, &mut frame)?;
    encode_quic_varint(qpack.len() as u64, &mut frame)?;
    frame.extend_from_slice(&qpack);
    Ok(frame)
}

struct PooledH3Slot {
    lease: Arc<QuicSessionLease>,
    /// Keep the client Control unidirectional stream open for the entire connection lifetime;
    /// closing it violates RFC 9114 §6.2.1 (`H3_CLOSED_CRITICAL_STREAM`).
    _control_send: SendStream,
    uni_reader_task: tokio::task::JoinHandle<()>,
    created_at: Instant,
    retired: Arc<AtomicBool>,
}

impl Drop for PooledH3Slot {
    fn drop(&mut self) {
        self.uni_reader_task.abort();
    }
}

impl PooledH3Slot {
    fn is_usable(&self, tunnel_timeout: Duration) -> bool {
        !self.retired.load(Ordering::Acquire)
            && self.lease.is_usable()
            && self.created_at.elapsed() < tunnel_timeout
    }

    fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }

    fn close_now(&self) {
        self.retired.store(true, Ordering::Release);
        self.uni_reader_task.abort();
        self.lease.close_immediately(b"network changed");
    }
}

#[derive(Clone)]
pub struct H3PoolSettings {
    pub server: String,
    pub port: u16,
    pub sni: String,
    pub skip_cert_verify: bool,
    pub custom_ca_der: Option<Vec<CertificateDer<'static>>>,
    pub extra_ca_der: Vec<CertificateDer<'static>>,
    pub alpn: Vec<Vec<u8>>,
    pub congestion: QuicCongestionControl,
    pub basic_auth_header: Option<String>,
    pub padding: bool,
    pub extra_headers: HashMap<String, String>,
    pub idle_timeout: Duration,
    pub tunnel_timeout: Duration,
    pub concurrency: usize,
    pub ech: Option<Arc<NaiveEchResolver>>,
    pub dns: Option<Arc<FakeIpDnsEngine>>,
}

pub struct H3TunnelPool {
    settings: H3PoolSettings,
    slots: Vec<Arc<AsyncMutex<Option<Arc<PooledH3Slot>>>>>,
    rr_cursor: AtomicUsize,
    low_power: Arc<AtomicBool>,
}

impl H3TunnelPool {
    pub fn new(settings: H3PoolSettings) -> Self {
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
                old.close_now();
                closed += 1;
            }
        }
        closed
    }

    fn effective_alpn(&self) -> Vec<Vec<u8>> {
        if self.settings.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            self.settings.alpn.clone()
        }
    }

    async fn connect_fresh_slot(&self) -> io::Result<Arc<PooledH3Slot>> {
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
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| io::Error::other(format!("failed building Quinn TLS 1.3 config: {e}")))?;
        let transport = build_quinn_transport_config(
            self.settings.congestion,
            Some(Duration::from_secs(15)),
            self.settings.idle_timeout.max(Duration::from_secs(30)),
            false,
        );
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(transport);

        let (endpoint, conn, _zero_rtt, pre_epoch) = dial_protected_quic_connection(
            &self.settings.server,
            self.settings.port,
            &self.settings.sni,
            &client_cfg,
            None,
            false,
            self.settings.dns.as_deref(),
        )
        .await?;

        // Open client Control unidirectional stream and send empty SETTINGS frame.
        let mut control_send = conn.open_uni().await.map_err(|e| {
            io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("NaiveProxy HTTP/3 control stream open failed: {e}"),
            )
        })?;
        let init_bytes = build_h3_control_stream_init();
        control_send.write_all(&init_bytes).await.map_err(|e| {
            io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("NaiveProxy HTTP/3 SETTINGS write failed: {e}"),
            )
        })?;

        // Drain server-initiated unidirectional streams (Control, QPACK, GREASE) cleanly.
        let conn_rx = conn.clone();
        let uni_reader_task = tokio::spawn(async move {
            while let Ok(mut recv) = conn_rx.accept_uni().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(Some(_n)) = recv.read(&mut buf).await {}
                });
            }
        });

        let lease = QuicSessionLease::new_with_epoch(pre_epoch, endpoint, conn);
        Ok(Arc::new(PooledH3Slot {
            lease,
            _control_send: control_send,
            uni_reader_task,
            created_at: Instant::now(),
            retired: Arc::new(AtomicBool::new(false)),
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
            let fresh = self.connect_fresh_slot().await?;
            *guard = Some(fresh);
        }
        Ok(())
    }

    async fn open_stream_on_slot(
        &self,
        slot: Arc<PooledH3Slot>,
        target: &TargetAddr,
    ) -> io::Result<BoxedStream> {
        let work_lease = slot.lease.acquire_work();
        let (mut send, mut recv) = slot.lease.conn.open_bi().await.map_err(|e| {
            io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("NaiveProxy HTTP/3 stream open failed: {e}"),
            )
        })?;
        let req_frame = build_h3_connect_headers_frame(
            target,
            self.settings.basic_auth_header.as_deref(),
            self.settings.padding,
            &self.settings.extra_headers,
        )?;
        let headers = with_handshake_timeout("Naive HTTP/3 CONNECT", async {
            send.write_all(&req_frame).await.map_err(|e| {
                io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("NaiveProxy HTTP/3 CONNECT write failed: {e}"),
                )
            })?;
            read_h3_headers_frame(&mut recv).await
        })
        .await?;

        let status = headers
            .iter()
            .find(|(k, _)| k == ":status")
            .and_then(|(_, v)| v.trim().parse::<u16>().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status) {
            let _ = send.reset(VarInt::from_u32(0));
            let kind = if status == 407 {
                io::ErrorKind::PermissionDenied
            } else {
                io::ErrorKind::ConnectionRefused
            };
            return Err(io::Error::new(
                kind,
                format!("NaiveProxy HTTP/3 CONNECT rejected with status {status}"),
            ));
        }

        let negotiated = if self.settings.padding {
            parse_padding_headers(headers.iter().map(|(k, v)| (k.as_str(), v.as_str())))?
        } else {
            PaddingType::None
        };

        let retired = Arc::clone(&slot.retired);
        let raw_stream = H3DataStream::new_with_slot(send, recv, Some(work_lease), Some(slot));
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
                Some(slot) if slot.is_usable(self.settings.tunnel_timeout) => {
                    Some(Arc::clone(slot))
                }
                Some(_) => {
                    if let Some(old) = guard.take() {
                        old.retire();
                    }
                    None
                }
                None => None,
            }
        };

        let mut tried_reused = false;
        if let Some(existing_slot) = existing {
            tried_reused = true;
            match self
                .open_stream_on_slot(Arc::clone(&existing_slot), target)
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
                            .is_some_and(|cur| Arc::ptr_eq(cur, &existing_slot))
                        {
                            if let Some(old) = guard.take() {
                                old.retire();
                            }
                            None
                        } else {
                            guard
                                .as_ref()
                                .filter(|cur| cur.is_usable(self.settings.tunnel_timeout))
                                .cloned()
                        }
                    };
                    if let Some(rep_slot) = replacement
                        && let Ok(stream) = self.open_stream_on_slot(rep_slot, target).await
                    {
                        return Ok(stream);
                    }
                }
            }
        }

        let fresh = self.connect_fresh_slot().await?;
        let res = self.open_stream_on_slot(Arc::clone(&fresh), target).await;
        if res.is_ok() || tried_reused {
            let mut guard = slot_lock.lock().await;
            if let Some(old) = guard.replace(fresh) {
                old.retire();
            }
        }
        res
    }
}
