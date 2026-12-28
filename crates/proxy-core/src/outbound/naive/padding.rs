use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Buf, BytesMut};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const PADDING_HEADER: &str = "padding";
pub const PADDING_TYPE_REQUEST_HEADER: &str = "padding-type-request";
pub const PADDING_TYPE_REPLY_HEADER: &str = "padding-type-reply";
pub const FASTOPEN_HEADER: &str = "fastopen";

pub const FIRST_PADDINGS: usize = 8;
pub const MAX_PADDING_SIZE: usize = 255;
pub const MAX_PADDED_BUFFER_SIZE: usize = 65_536;
const FRAME_HEADER_SIZE: usize = 3;

/// Printable ASCII bytes whose HPACK/QPACK Huffman code length is >= 8 bits, ensuring
/// frame-padding header values are transmitted uncompressed and resist indexing.
const NONINDEX_ALPHABET: &[u8; 16] = b"!#$()+<>?@[]^`{}";
const NONINDEX_TAIL: u8 = b'~';

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaddingType {
    None,
    Variant1,
}

impl PaddingType {
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::None => "0",
            Self::Variant1 => "1",
        }
    }

    pub fn parse_wire(raw: &str) -> Option<Self> {
        match raw.trim() {
            "0" => Some(Self::None),
            "1" => Some(Self::Variant1),
            _ => None,
        }
    }
}

/// Generate a pseudo-random non-Huffman-coded padding header value of length in `[min_len, max_len]`.
/// Client requests use `16..=32`; server replies use `30..=61`.
pub fn generate_padding_header_value(min_len: usize, max_len: usize) -> String {
    let mut rng = rand::rng();
    let len = rng.random_range(min_len..=max_len);
    let mut unique_bits: u64 = rng.random();
    let mut out = Vec::with_capacity(len);
    let first = len.min(16);
    for _ in 0..first {
        out.push(NONINDEX_ALPHABET[(unique_bits & 0x0f) as usize]);
        unique_bits >>= 4;
    }
    while out.len() < len {
        out.push(NONINDEX_TAIL);
    }
    String::from_utf8(out).expect("NONINDEX_ALPHABET and NONINDEX_TAIL are valid ASCII")
}

/// Negotiate server padding capability from CONNECT response headers.
/// Mirrors NaiveProxy's `ParsePaddingHeaders`:
/// - If `padding-type-reply` is present, parse `"0"`/`"1"` (invalid value fails closed).
/// - Otherwise, if `padding` header is present, negotiate `PaddingType::Variant1`.
/// - Otherwise, interoperate unpadded (`PaddingType::None`).
pub fn parse_padding_headers<'a, I>(headers: I) -> io::Result<PaddingType>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut has_padding = false;
    let mut reply_val: Option<&'a str> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case(PADDING_HEADER) {
            has_padding = true;
        } else if k.eq_ignore_ascii_case(PADDING_TYPE_REPLY_HEADER) {
            reply_val = Some(v);
        }
    }
    match reply_val {
        Some(raw) => PaddingType::parse_wire(raw).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid NaiveProxy {PADDING_TYPE_REPLY_HEADER} header value"),
            )
        }),
        None if has_padding => Ok(PaddingType::Variant1),
        None => Ok(PaddingType::None),
    }
}

/// Negotiate client padding capability from CONNECT request headers (server-side helper).
pub fn parse_request_padding_headers<'a, I>(headers: I) -> io::Result<PaddingType>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut has_padding = false;
    let mut req_val: Option<&'a str> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case(PADDING_HEADER) {
            has_padding = true;
        } else if k.eq_ignore_ascii_case(PADDING_TYPE_REQUEST_HEADER) {
            req_val = Some(v);
        }
    }
    match req_val {
        Some(raw) => {
            for part in raw.split(',') {
                let pt = PaddingType::parse_wire(part).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid NaiveProxy {PADDING_TYPE_REQUEST_HEADER} header value"),
                    )
                })?;
                if pt == PaddingType::Variant1 || pt == PaddingType::None {
                    return Ok(pt);
                }
            }
            Ok(PaddingType::None)
        }
        None if has_padding => Ok(PaddingType::Variant1),
        None => Ok(PaddingType::None),
    }
}

/// Separate read decoder state tracking both remaining payload and padding lengths cleanly.
#[derive(Clone, Copy, Debug)]
enum DecoderState {
    LenHi,
    LenLo(u16),
    PadLen(usize),
    Payload { payload_rem: usize, pad_rem: usize },
    Padding(usize),
}

/// Bidirectional NaiveProxy Variant1 padding codec wrapper.
pub struct NaiveVariant1Stream<S> {
    inner: S,
    is_server: bool,
    read_state: DecoderState,
    frames_read: usize,
    read_raw: BytesMut,
    frames_written: usize,
    write_buf: BytesMut,
    pending_user_len: usize,
}

impl<S> NaiveVariant1Stream<S> {
    pub fn new(inner: S, is_server: bool) -> Self {
        Self {
            inner,
            is_server,
            read_state: DecoderState::LenHi,
            frames_read: 0,
            read_raw: BytesMut::with_capacity(4096),
            frames_written: 0,
            write_buf: BytesMut::new(),
            pending_user_len: 0,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    fn choose_padding_size(&self, payload_len: usize) -> usize {
        let mut rng = rand::rng();
        if self.is_server && payload_len < 100 {
            let min_pad = MAX_PADDING_SIZE.saturating_sub(payload_len);
            rng.random_range(min_pad..=MAX_PADDING_SIZE)
        } else {
            rng.random_range(0..=MAX_PADDING_SIZE)
        }
    }

    fn consume_raw_into(&mut self, out: &mut ReadBuf<'_>) -> usize {
        let mut emitted = 0usize;
        while !self.read_raw.is_empty() {
            if self.frames_read >= FIRST_PADDINGS {
                if out.remaining() == 0 {
                    break;
                }
                let take = out.remaining().min(self.read_raw.len());
                out.put_slice(&self.read_raw.split_to(take));
                emitted += take;
                break;
            }
            match self.read_state {
                DecoderState::LenHi => {
                    let hi = self.read_raw.get_u8();
                    self.read_state = DecoderState::LenLo(u16::from(hi) << 8);
                }
                DecoderState::LenLo(hi) => {
                    let lo = self.read_raw.get_u8();
                    self.read_state = DecoderState::PadLen((hi | u16::from(lo)) as usize);
                }
                DecoderState::PadLen(payload_len) => {
                    let pad_len = self.read_raw.get_u8() as usize;
                    if payload_len > 0 {
                        self.read_state = DecoderState::Payload {
                            payload_rem: payload_len,
                            pad_rem: pad_len,
                        };
                    } else if pad_len > 0 {
                        self.read_state = DecoderState::Padding(pad_len);
                    } else {
                        self.frames_read += 1;
                        self.read_state = DecoderState::LenHi;
                    }
                }
                DecoderState::Payload {
                    payload_rem,
                    pad_rem,
                } => {
                    if out.remaining() == 0 {
                        break;
                    }
                    let take = payload_rem.min(self.read_raw.len()).min(out.remaining());
                    out.put_slice(&self.read_raw.split_to(take));
                    emitted += take;
                    let left = payload_rem - take;
                    if left == 0 {
                        if pad_rem > 0 {
                            self.read_state = DecoderState::Padding(pad_rem);
                        } else {
                            self.frames_read += 1;
                            self.read_state = DecoderState::LenHi;
                        }
                    } else {
                        self.read_state = DecoderState::Payload {
                            payload_rem: left,
                            pad_rem,
                        };
                    }
                }
                DecoderState::Padding(pad_rem) => {
                    let drop_n = pad_rem.min(self.read_raw.len());
                    self.read_raw.advance(drop_n);
                    let left = pad_rem - drop_n;
                    if left == 0 {
                        self.frames_read += 1;
                        self.read_state = DecoderState::LenHi;
                    } else {
                        self.read_state = DecoderState::Padding(left);
                    }
                }
            }
        }
        emitted
    }

    fn drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while !self.write_buf.is_empty() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.write_buf))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "underlying NaiveProxy stream returned 0 bytes while draining padded frame",
                )));
            }
            self.write_buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for NaiveVariant1Stream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.read_raw.is_empty() {
                let emitted = self.consume_raw_into(out);
                if emitted > 0 {
                    return Poll::Ready(Ok(()));
                }
                // Pure padding / header bytes were consumed without emitting payload yet;
                // continue looping to pull more bytes from `inner` so we never signal fake EOF.
            }

            // Once all FIRST_PADDINGS frames have been decoded and raw buffer is empty,
            // read straight into the caller's buffer with zero extra copies.
            if self.frames_read >= FIRST_PADDINGS && self.read_raw.is_empty() {
                return Pin::new(&mut self.inner).poll_read(cx, out);
            }

            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rbuf))?;
            let filled = rbuf.filled();
            if filled.is_empty() {
                if self.frames_read >= FIRST_PADDINGS
                    || matches!(self.read_state, DecoderState::LenHi)
                {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF mid-frame in NaiveProxy Variant1 padded stream",
                )));
            }
            self.read_raw.extend_from_slice(filled);
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for NaiveVariant1Stream<S> {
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

        if self.frames_written >= FIRST_PADDINGS {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }

        let pad_len = self.choose_padding_size(buf.len());
        let max_payload =
            (MAX_PADDED_BUFFER_SIZE - FRAME_HEADER_SIZE - pad_len).min(u16::MAX as usize);
        let payload_len = buf.len().min(max_payload);
        let total = FRAME_HEADER_SIZE + payload_len + pad_len;

        self.write_buf.reserve(total);
        self.write_buf.extend_from_slice(&[
            (payload_len >> 8) as u8,
            (payload_len & 0xff) as u8,
            pad_len as u8,
        ]);
        self.write_buf.extend_from_slice(&buf[..payload_len]);
        let new_len = self.write_buf.len() + pad_len;
        self.write_buf.resize(new_len, 0u8);
        self.frames_written += 1;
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
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_buf.is_empty() {
            ready!(self.drain_write_buf(cx))?;
            self.pending_user_len = 0;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn padding_header_generation_and_negotiation() {
        for _ in 0..32 {
            let req = generate_padding_header_value(16, 32);
            assert!((16..=32).contains(&req.len()));
            assert!(
                req.bytes()
                    .all(|b| NONINDEX_ALPHABET.contains(&b) || b == NONINDEX_TAIL)
            );

            let resp = generate_padding_header_value(30, 61);
            assert!((30..=61).contains(&resp.len()));
            assert!(
                resp.bytes()
                    .all(|b| NONINDEX_ALPHABET.contains(&b) || b == NONINDEX_TAIL)
            );
        }

        // Caddy-style: `Padding` header alone implies Variant1.
        assert_eq!(
            parse_padding_headers([("padding", "!#$~~~~~~")]).unwrap(),
            PaddingType::Variant1
        );
        // Explicit reply overrides presence of `padding`.
        assert_eq!(
            parse_padding_headers([("padding", "~~~"), ("padding-type-reply", "0")]).unwrap(),
            PaddingType::None
        );
        assert_eq!(
            parse_padding_headers([("padding-type-reply", "1")]).unwrap(),
            PaddingType::Variant1
        );
        assert_eq!(
            parse_padding_headers([("content-length", "0")]).unwrap(),
            PaddingType::None
        );
        assert!(parse_padding_headers([("padding-type-reply", "9")]).is_err());
    }

    #[tokio::test]
    async fn variant1_roundtrip_handles_pure_padding_drip_and_transition_after_8_frames() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let mut client = NaiveVariant1Stream::new(client_io, false);
        let mut server = NaiveVariant1Stream::new(server_io, true);

        let writer = tokio::spawn(async move {
            for i in 0..12usize {
                let msg = format!("naive-frame-{i:02}-{}", "x".repeat(i * 17));
                client.write_all(msg.as_bytes()).await.unwrap();
                client.flush().await.unwrap();
            }
            // Write >65535 bytes on frame 13 (raw passthrough) to verify transition.
            let big = vec![0x5au8; 80_000];
            client.write_all(&big).await.unwrap();
            client.flush().await.unwrap();
            client.shutdown().await.unwrap();
        });

        let mut received = Vec::new();
        server.read_to_end(&mut received).await.unwrap();
        writer.await.unwrap();

        let mut expected = Vec::new();
        for i in 0..12usize {
            let msg = format!("naive-frame-{i:02}-{}", "x".repeat(i * 17));
            expected.extend_from_slice(msg.as_bytes());
        }
        expected.extend_from_slice(&vec![0x5au8; 80_000]);
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn variant1_reader_skips_pure_padding_and_byte_by_byte_drip_without_fake_eof() {
        let (mut raw_tx, raw_rx) = tokio::io::duplex(128);
        let mut padded_rx = NaiveVariant1Stream::new(raw_rx, false);

        let feeder = tokio::spawn(async move {
            // Frame 1: pure padding (payload_len = 0, pad_len = 5)
            let mut wire = vec![0x00, 0x00, 0x05, 0, 0, 0, 0, 0];
            // Frame 2: payload "hi!" with 3 bytes padding
            wire.extend_from_slice(&[0x00, 0x03, 0x03, b'h', b'i', b'!', 0, 0, 0]);
            // Frames 3..=8: minimal 1-byte payloads
            for b in b"345678" {
                wire.extend_from_slice(&[0x00, 0x01, 0x01, *b, 0]);
            }
            // Frame 9+: unpadded raw bytes
            wire.extend_from_slice(b"-RAW");

            for byte in wire {
                raw_tx.write_all(&[byte]).await.unwrap();
                raw_tx.flush().await.unwrap();
                tokio::task::yield_now().await;
            }
            raw_tx.shutdown().await.unwrap();
        });

        let mut got = Vec::new();
        padded_rx.read_to_end(&mut got).await.unwrap();
        feeder.await.unwrap();
        assert_eq!(got, b"hi!345678-RAW");
    }

    #[tokio::test]
    async fn variant1_write_splits_large_first_frame_cleanly() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let mut client = NaiveVariant1Stream::new(client_io, false);
        let mut server = NaiveVariant1Stream::new(server_io, true);

        let big: Vec<u8> = (0..100_000usize).map(|i| (i % 251) as u8).collect();
        let big_tx = big.clone();
        let w = tokio::spawn(async move {
            client.write_all(&big_tx).await.unwrap();
            client.flush().await.unwrap();
            client.shutdown().await.unwrap();
        });

        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        w.await.unwrap();
        assert_eq!(got, big);
    }

    #[tokio::test]
    async fn variant1_reports_unexpected_eof_mid_frame() {
        let (mut raw_tx, raw_rx) = tokio::io::duplex(64);
        let mut padded_rx = NaiveVariant1Stream::new(raw_rx, false);

        raw_tx
            .write_all(&[0x00, 0x05, 0x02, b'a', b'b'])
            .await
            .unwrap();
        drop(raw_tx);

        let mut buf = [0u8; 16];
        let mut saw_err = false;
        loop {
            match padded_rx.read(&mut buf).await {
                Ok(0) => break,
                Ok(_) => continue,
                Err(e) => {
                    assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
                    saw_err = true;
                    break;
                }
            }
        }
        assert!(saw_err);
    }
}
