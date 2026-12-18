use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::{Buf, BytesMut};
use ipnet::Ipv4Net;
use parking_lot::{Mutex, RwLock};
use smoltcp::{
    iface::{Config as IfaceConfig, Interface, PollResult, SocketHandle, SocketSet},
    phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp,
    time::{Duration as SmolDuration, Instant as SmolInstant},
    wire::{
        Icmpv6DstUnreachable, Icmpv6Packet, Icmpv6Repr, IpAddress, IpCidr, IpListenEndpoint,
        IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, Ipv6Address, Ipv6Packet, Ipv6Repr,
        TcpPacket, UdpPacket, UdpRepr,
    },
};
use tokio::{
    io::{AsyncRead, AsyncWriteExt},
    sync::{Notify, Semaphore, mpsc, watch},
    task::{AbortHandle, JoinHandle},
};

use crate::{
    addr::{HostName, TargetAddr},
    inbound::{
        sniff::{
            MAX_SNIFF_BYTES, RealIpTlsOverrideGuard, SniffOutcomeWithProto, SniffedProtocol,
            resolve_real_ip_tcp_dial_target, sniff_tcp_protocol,
        },
        udp_nat::UdpNatManager,
    },
    platform::process::SocketTransport,
    router::Router,
    tracker::{SessionResetter, TelemetryHub},
};

pub const TUN_PACKET_QUEUE_CAPACITY: usize = 4096;
const TUN_DEVICE_RX_MAX_PACKETS: usize = 4096;
const TUN_FLOW_STREAM_CAPACITY: usize = 64;
/// Per-direction byte budget for each flow's `mpsc` stream queue (`to_remote` / `from_remote`).
/// Caps worst-case per-flow queued payload memory under slow-reader congestion while allowing
/// 1 in-flight chunk whenever `queued_bytes == 0` so oversized chunks never deadlock.
const TUN_FLOW_MAX_QUEUED_BYTES: usize = 256 * 1024;
/// Maximum uplink bytes drained from a single `smoltcp` socket per event-loop tick.
const TUN_UPLINK_RECV_CHUNK_MAX: usize = 32 * 1024;
/// Transient stack read buffer size used inside `poll_fn` on the downlink reader so idle
/// established TCP flows pin 0 bytes of read-buffer heap instead of a persistent 64 KiB `Vec`.
const TUN_DOWNLINK_READ_BUF_SIZE: usize = 16 * 1024;
/// Per-direction `smoltcp` TCP socket ring buffer size (`rx_buf` + `tx_buf` per active flow).
///
/// `smoltcp` only terminates the `<0.5ms` RTT local `tun0` leg (never the WAN RTT, which is
/// terminated by the OS kernel TCP stack on the outbound socket). A 32 KiB window across a
/// `<0.5ms` local `tun0` link still sustains >500 Mbps per stream (`32 KiB / 0.5 ms = 524 Mbps`)
/// while halving Android/iOS per-flow `smoltcp` socket RAM from 128 KiB to 64 KiB.
#[cfg(any(target_os = "android", target_os = "ios"))]
pub(crate) const TUN_TCP_SOCKET_BUF_SIZE: usize = 32 * 1024;
/// Per-direction `smoltcp` TCP socket ring buffer size (`rx_buf` + `tx_buf` per active flow).
///
/// Desktop targets keep 64 KiB per direction; mobile targets (`android`/`ios`) use 32 KiB because
/// `smoltcp` only terminates the `<0.5ms` RTT local `tun0` leg, halving mobile per-flow socket RAM
/// while sustaining >500 Mbps/stream.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) const TUN_TCP_SOCKET_BUF_SIZE: usize = 64 * 1024;
const MAX_TUN_TCP_FLOWS: usize = 2048;
const MAX_HALF_OPEN_SYN_FLOWS: usize = 256;
const MAX_TUN_UDP_INFLIGHT: usize = 512;
const MAX_TUN_UDP_SESSIONS: usize = 512;
const TCP_SYN_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const OUTBOUND_CONNECT_HARD_REAP_GRACE: Duration = Duration::from_secs(2);
/// Local `tun0`-only `smoltcp` TCP keep-alive probe interval (120s) and socket inactivity
/// timeout (180s). Because `smoltcp` only faces the local OS kernel over `tun0` (never WAN NATs),
/// relaxing keep-alive from 45s to 120s cuts light-idle userspace timer wakeups by ~2.7x while
/// still reaping dead local peer sockets within 180s.
pub(crate) const TUN_SMOLTCP_TCP_KEEPALIVE: Duration = Duration::from_secs(120);
pub(crate) const TUN_SMOLTCP_TCP_TIMEOUT: Duration = Duration::from_secs(180);
/// Minimum interval between full-table idle/deadline sweeps while traffic is actively arriving.
/// Cached earliest deadlines are still honored immediately, and wall-clock jumps (Android AP
/// suspend) or explicit `SessionResetter` wakeups force an immediate full sweep.
const TUN_IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(2);
/// Established TUN TCP idle ceiling (30 minutes).
/// Long-lived mobile and desktop channels — such as domestic push (`:5223`, 3m heartbeat),
/// Telegram MTProto, SSH/WebSockets, and Google FCM (`mtalk.google.com:5228`, 15m Wi-Fi /
/// 28m cellular heartbeat) — routinely stay application-quiet well beyond 120s while both the
/// local `smoltcp` keep-alive (120s/180s) and outbound OS TCP keepalive (45s/15s desktop,
/// 180s/30s mobile) verify peer liveness. Retaining a finite 30m ceiling (checked against both
/// monotonic and wall-clock time) still evicts genuinely abandoned post-deep-sleep zombie flows
/// upon wake.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(1800);
/// Under flow-table saturation (`flows.len() >= MAX_TUN_TCP_FLOWS`), evict the single stalest
/// established flow idle beyond this threshold before dropping incoming SYNs.
const TCP_PRESSURE_EVICT_IDLE_AGE: Duration = Duration::from_secs(120);
const TCP_HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Bounded handle to interact with the userspace `smoltcp` TUN stack via raw L3 IPv4/IPv6 packets.
/// Uses bounded `mpsc` channels to enforce end-to-end memory limits and backpressure.
pub struct VirtualTunHandle {
    /// Inject an L3 IPv4/IPv6 packet from the host OS / guest app into the TUN stack.
    pub ingress_tx: mpsc::Sender<Vec<u8>>,
    /// Receive L3 IPv4/IPv6 packets emitted by the TUN stack back toward the host OS / guest app.
    pub egress_rx: mpsc::Receiver<Vec<u8>>,
}

struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_sender: mpsc::Sender<Vec<u8>>,
}

struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct ChannelTxToken {
    permit: mpsc::OwnedPermit<Vec<u8>>,
}

impl TxToken for ChannelTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut pkt = vec![0u8; len];
        let res = f(&mut pkt);
        let _ = self.permit.send(pkt);
        res
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a> = VecRxToken;
    type TxToken<'a> = ChannelTxToken;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.rx_queue.is_empty() {
            return None;
        }
        let Ok(permit) = self.tx_sender.clone().try_reserve_owned() else {
            return None;
        };
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), ChannelTxToken { permit }))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        let Ok(permit) = self.tx_sender.clone().try_reserve_owned() else {
            return None;
        };
        Some(ChannelTxToken { permit })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

#[derive(Debug)]
struct FlowByteBudget {
    queued_bytes: AtomicUsize,
    max_bytes: usize,
    space_notify: Notify,
}

impl FlowByteBudget {
    fn new(max_bytes: usize) -> Self {
        Self {
            queued_bytes: AtomicUsize::new(0),
            max_bytes,
            space_notify: Notify::new(),
        }
    }

    #[cfg(test)]
    fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Acquire)
    }

    /// Bytes currently available for a non-blocking single-producer send.
    /// Returns `usize::MAX` when `queued_bytes == 0` so a single chunk larger than `max_bytes`
    /// can always make forward progress without deadlocking.
    fn available_nonblocking(&self) -> usize {
        let cur = self.queued_bytes.load(Ordering::Acquire);
        if cur == 0 {
            usize::MAX
        } else {
            self.max_bytes.saturating_sub(cur)
        }
    }

    fn try_acquire(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let mut cur = self.queued_bytes.load(Ordering::Acquire);
        loop {
            // Allow 1 in-flight chunk when completely empty so a single oversized chunk never
            // deadlocks even if `bytes > max_bytes`.
            if cur > 0 && cur.saturating_add(bytes) > self.max_bytes {
                return false;
            }
            match self.queued_bytes.compare_exchange_weak(
                cur,
                cur.saturating_add(bytes),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let prev = self.queued_bytes.fetch_sub(bytes, Ordering::AcqRel);
        debug_assert!(
            prev >= bytes,
            "FlowByteBudget underflow: prev={prev} < bytes={bytes}"
        );
        self.space_notify.notify_waiters();
    }
}

/// RAII payload chunk owned by a byte-bounded per-flow stream queue.
/// Automatically releases its accounted bytes on dequeue/drop or channel teardown so permits
/// can never leak.
struct FlowChunk {
    bytes: Vec<u8>,
    accounted_bytes: usize,
    budget: Arc<FlowByteBudget>,
}

impl std::ops::Deref for FlowChunk {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

impl AsRef<[u8]> for FlowChunk {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for FlowChunk {
    fn drop(&mut self) {
        if self.accounted_bytes > 0 {
            self.budget.release(self.accounted_bytes);
        }
    }
}

#[derive(Clone)]
struct FlowStreamSender {
    inner: mpsc::Sender<FlowChunk>,
    budget: Arc<FlowByteBudget>,
}

struct FlowStreamPermit<'a> {
    permit: mpsc::Permit<'a, FlowChunk>,
    budget: &'a Arc<FlowByteBudget>,
}

impl FlowStreamPermit<'_> {
    fn send(self, bytes: Vec<u8>) {
        let accounted_bytes = bytes.len();
        if accounted_bytes > 0 {
            self.budget
                .queued_bytes
                .fetch_add(accounted_bytes, Ordering::AcqRel);
        }
        self.permit.send(FlowChunk {
            bytes,
            accounted_bytes,
            budget: Arc::clone(self.budget),
        });
    }
}

impl FlowStreamSender {
    fn available_bytes_nonblocking(&self) -> usize {
        self.budget.available_nonblocking()
    }

    fn has_capacity(&self) -> bool {
        self.inner.capacity() > 0 && self.budget.available_nonblocking() > 0
    }

    fn try_reserve(&self) -> Result<FlowStreamPermit<'_>, mpsc::error::TrySendError<()>> {
        self.inner.try_reserve().map(|permit| FlowStreamPermit {
            permit,
            budget: &self.budget,
        })
    }

    #[cfg(test)]
    fn try_send(&self, bytes: Vec<u8>) -> Result<(), mpsc::error::TrySendError<Vec<u8>>> {
        let len = bytes.len();
        let permit = match self.inner.try_reserve() {
            Ok(p) => p,
            Err(mpsc::error::TrySendError::Full(())) => {
                return Err(mpsc::error::TrySendError::Full(bytes));
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                return Err(mpsc::error::TrySendError::Closed(bytes));
            }
        };
        if !self.budget.try_acquire(len) {
            return Err(mpsc::error::TrySendError::Full(bytes));
        }
        permit.send(FlowChunk {
            bytes,
            accounted_bytes: len,
            budget: Arc::clone(&self.budget),
        });
        Ok(())
    }

    async fn send(&self, bytes: Vec<u8>) -> Result<(), mpsc::error::SendError<Vec<u8>>> {
        let len = bytes.len();
        let permit = match self.inner.reserve().await {
            Ok(p) => p,
            Err(_) => return Err(mpsc::error::SendError(bytes)),
        };
        if len > 0 {
            loop {
                // Register waiter BEFORE checking `try_acquire` to prevent lost wakeups.
                let notified = self.budget.space_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                if self.budget.try_acquire(len) {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = self.inner.closed() => return Err(mpsc::error::SendError(bytes)),
                    _ = notified => {}
                }
            }
        }
        permit.send(FlowChunk {
            bytes,
            accounted_bytes: len,
            budget: Arc::clone(&self.budget),
        });
        Ok(())
    }

    async fn closed(&self) {
        self.inner.closed().await;
    }

    #[cfg(test)]
    fn queued_bytes(&self) -> usize {
        self.budget.queued_bytes()
    }
}

struct FlowStreamReceiver {
    inner: mpsc::Receiver<FlowChunk>,
    #[cfg(test)]
    budget: Arc<FlowByteBudget>,
}

impl FlowStreamReceiver {
    async fn recv(&mut self) -> Option<FlowChunk> {
        self.inner.recv().await
    }

    fn try_recv(&mut self) -> Result<FlowChunk, mpsc::error::TryRecvError> {
        self.inner.try_recv()
    }

    #[cfg(test)]
    fn queued_bytes(&self) -> usize {
        self.budget.queued_bytes()
    }
}

fn flow_stream_channel(
    slot_capacity: usize,
    max_queued_bytes: usize,
) -> (FlowStreamSender, FlowStreamReceiver) {
    let (tx, rx) = mpsc::channel(slot_capacity);
    let budget = Arc::new(FlowByteBudget::new(max_queued_bytes));
    (
        FlowStreamSender {
            inner: tx,
            budget: Arc::clone(&budget),
        },
        FlowStreamReceiver {
            inner: rx,
            #[cfg(test)]
            budget,
        },
    )
}

/// Read a single downlink chunk into a transient 16 KiB stack buffer inside `poll_fn` so idle
/// established TCP flows (which may remain parked for up to `TCP_IDLE_TIMEOUT`) pin 0 bytes of
/// read-buffer heap instead of holding a persistent 64 KiB `Vec<u8>`.
async fn read_downlink_chunk<R: AsyncRead + Unpin>(rd: &mut R) -> io::Result<Vec<u8>> {
    std::future::poll_fn(|cx| {
        let mut stack_buf = [std::mem::MaybeUninit::<u8>::uninit(); TUN_DOWNLINK_READ_BUF_SIZE];
        let mut read_buf = tokio::io::ReadBuf::uninit(&mut stack_buf);
        match std::pin::Pin::new(&mut *rd).poll_read(cx, &mut read_buf) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Ok(())) => {
                std::task::Poll::Ready(Ok(read_buf.filled().to_vec()))
            }
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
        }
    })
    .await
}

/// Shared wakeup coordinator between outbound `flow_task`s / `SessionResetter` and the TUN loop.
/// Tracks the exact set of ready `FourTuple`s so per-packet wakes only step dirty flows instead of
/// scanning all idle established flows.
struct FlowWakeHub {
    wake_notify: Notify,
    ready_tuples: Mutex<HashSet<FourTuple>>,
    force_full_sweep: AtomicBool,
}

impl FlowWakeHub {
    fn new() -> Self {
        Self {
            wake_notify: Notify::new(),
            ready_tuples: Mutex::new(HashSet::new()),
            force_full_sweep: AtomicBool::new(false),
        }
    }

    fn notify_flow(&self, tuple: FourTuple) {
        self.ready_tuples.lock().insert(tuple);
        self.wake_notify.notify_one();
    }

    fn request_full_sweep(&self) {
        self.force_full_sweep.store(true, Ordering::Release);
        self.wake_notify.notify_one();
    }

    fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.wake_notify.notified()
    }

    fn drain_ready_into(
        &self,
        dst: &mut HashSet<FourTuple>,
        active_flows: &HashMap<FourTuple, BridgeFlow>,
    ) -> bool {
        let mut guard = self.ready_tuples.lock();
        for tuple in guard.drain() {
            if active_flows.contains_key(&tuple) {
                dst.insert(tuple);
            }
        }
        drop(guard);
        self.force_full_sweep.swap(false, Ordering::AcqRel)
    }
}

struct BridgeFlow {
    handle: SocketHandle,
    established: bool,
    remote_connected: Arc<AtomicBool>,
    dial_timeout_notify: Arc<Notify>,
    dial_timeout_notified_at: Option<(Instant, u64)>,
    created_at: Instant,
    created_wall_ms: u64,
    last_active: Instant,
    last_active_wall_ms: u64,
    fin_started_at: Option<Instant>,
    fin_started_wall_ms: Option<u64>,
    pending_tx: BytesMut,
    from_remote_rx: FlowStreamReceiver,
    to_remote_tx: Option<FlowStreamSender>,
    _bridge_closed_rx: watch::Receiver<()>,
    remote_eof: bool,
    remote_failed: Arc<AtomicBool>,
    task_abort: AbortHandle,
}

impl BridgeFlow {
    fn is_dial_timed_out(&self, now: Instant, now_wall_ms: u64) -> bool {
        !self.remote_connected.load(Ordering::Acquire)
            && (now.saturating_duration_since(self.created_at) > OUTBOUND_CONNECT_TIMEOUT
                || now_wall_ms.saturating_sub(self.created_wall_ms)
                    > OUTBOUND_CONNECT_TIMEOUT.as_millis() as u64)
    }

    /// Notify `flow_task` once when outbound dialing exceeds `OUTBOUND_CONNECT_TIMEOUT`, recording
    /// the delivery timestamp so `OUTBOUND_CONNECT_HARD_REAP_GRACE` is always granted even after
    /// an Android deep-sleep wall-clock jump.
    fn notify_dial_timeout_if_needed(&mut self, now: Instant, now_wall_ms: u64) -> bool {
        if self.dial_timeout_notified_at.is_none() && self.is_dial_timed_out(now, now_wall_ms) {
            self.dial_timeout_notified_at = Some((now, now_wall_ms));
            self.dial_timeout_notify.notify_one();
            true
        } else {
            false
        }
    }

    fn effective_idle_duration(&self, now: Instant, now_wall_ms: u64) -> Duration {
        let idle_mono = now.saturating_duration_since(self.last_active);
        let idle_wall = Duration::from_millis(now_wall_ms.saturating_sub(self.last_active_wall_ms));
        idle_mono.max(idle_wall)
    }

    fn is_timed_out(&self, now: Instant, now_wall_ms: u64, send_queue_bytes: usize) -> bool {
        let syn_timed_out = !self.established
            && (now.saturating_duration_since(self.created_at) > TCP_SYN_HANDSHAKE_TIMEOUT
                || now_wall_ms.saturating_sub(self.created_wall_ms)
                    > TCP_SYN_HANDSHAKE_TIMEOUT.as_millis() as u64);
        let remote_connected = self.remote_connected.load(Ordering::Acquire);
        // Enforce hard-reap grace relative to when `dial_timeout_notify` was delivered (not
        // `created_wall_ms`) so waking from a >17s Android AP suspend never aborts `flow_task`
        // in the same poll tick before `ConnectionGuard::record_failed()` executes.
        let dial_hard_timed_out = !remote_connected
            && self
                .dial_timeout_notified_at
                .is_some_and(|(notified_mono, notified_wall_ms)| {
                    now.saturating_duration_since(notified_mono) > OUTBOUND_CONNECT_HARD_REAP_GRACE
                        || now_wall_ms.saturating_sub(notified_wall_ms)
                            > OUTBOUND_CONNECT_HARD_REAP_GRACE.as_millis() as u64
                });
        // Apply `TCP_IDLE_TIMEOUT` only after outbound connect succeeds; pending dials are
        // strictly bounded by `notify_dial_timeout_if_needed` + `dial_hard_timed_out` so a long
        // suspend wakeup cannot preempt the 2s `record_failed()` grace window either.
        let idle_timed_out =
            remote_connected && self.effective_idle_duration(now, now_wall_ms) > TCP_IDLE_TIMEOUT;
        let fin_age_exceeded = self
            .fin_started_at
            .is_some_and(|t| now.saturating_duration_since(t) > TCP_HALF_CLOSE_TIMEOUT)
            || self.fin_started_wall_ms.is_some_and(|w| {
                now_wall_ms.saturating_sub(w) > TCP_HALF_CLOSE_TIMEOUT.as_millis() as u64
            });
        let fin_idle_exceeded = now.saturating_duration_since(self.last_active)
            > TCP_HALF_CLOSE_TIMEOUT
            || now_wall_ms.saturating_sub(self.last_active_wall_ms)
                > TCP_HALF_CLOSE_TIMEOUT.as_millis() as u64;
        let fin_timed_out = fin_age_exceeded
            && fin_idle_exceeded
            && self.pending_tx.is_empty()
            && send_queue_bytes == 0;
        syn_timed_out || dial_hard_timed_out || idle_timed_out || fin_timed_out
    }

    fn next_timeout_delay(
        &self,
        now: Instant,
        now_wall_ms: u64,
        send_queue_bytes: usize,
    ) -> Option<Duration> {
        let mut delay: Option<Duration> = None;
        let remote_connected = self.remote_connected.load(Ordering::Acquire);
        if !self.established || !remote_connected {
            let (rem_mono, rem_wall) = if !self.established {
                (
                    TCP_SYN_HANDSHAKE_TIMEOUT
                        .saturating_sub(now.saturating_duration_since(self.created_at)),
                    TCP_SYN_HANDSHAKE_TIMEOUT.saturating_sub(Duration::from_millis(
                        now_wall_ms.saturating_sub(self.created_wall_ms),
                    )),
                )
            } else if let Some((notified_mono, notified_wall_ms)) = self.dial_timeout_notified_at {
                (
                    OUTBOUND_CONNECT_HARD_REAP_GRACE
                        .saturating_sub(now.saturating_duration_since(notified_mono)),
                    OUTBOUND_CONNECT_HARD_REAP_GRACE.saturating_sub(Duration::from_millis(
                        now_wall_ms.saturating_sub(notified_wall_ms),
                    )),
                )
            } else {
                (
                    OUTBOUND_CONNECT_TIMEOUT
                        .saturating_sub(now.saturating_duration_since(self.created_at)),
                    OUTBOUND_CONNECT_TIMEOUT.saturating_sub(Duration::from_millis(
                        now_wall_ms.saturating_sub(self.created_wall_ms),
                    )),
                )
            };
            delay = fold_min_delay(delay, rem_mono.min(rem_wall).max(Duration::from_millis(1)));
        }
        if remote_connected {
            let rem_idle_mono =
                TCP_IDLE_TIMEOUT.saturating_sub(now.saturating_duration_since(self.last_active));
            let rem_idle_wall = TCP_IDLE_TIMEOUT.saturating_sub(Duration::from_millis(
                now_wall_ms.saturating_sub(self.last_active_wall_ms),
            ));
            delay = fold_min_delay(
                delay,
                rem_idle_mono
                    .min(rem_idle_wall)
                    .max(Duration::from_millis(1)),
            );
        }
        if let Some(fin_t) = self.fin_started_at
            && self.pending_tx.is_empty()
            && send_queue_bytes == 0
        {
            let mut rem_fin_age =
                TCP_HALF_CLOSE_TIMEOUT.saturating_sub(now.saturating_duration_since(fin_t));
            if let Some(fin_w) = self.fin_started_wall_ms {
                let rem_fin_wall = TCP_HALF_CLOSE_TIMEOUT
                    .saturating_sub(Duration::from_millis(now_wall_ms.saturating_sub(fin_w)));
                rem_fin_age = rem_fin_age.min(rem_fin_wall);
            }
            let rem_fin_idle_mono = TCP_HALF_CLOSE_TIMEOUT
                .saturating_sub(now.saturating_duration_since(self.last_active));
            let rem_fin_idle_wall = TCP_HALF_CLOSE_TIMEOUT.saturating_sub(Duration::from_millis(
                now_wall_ms.saturating_sub(self.last_active_wall_ms),
            ));
            let rem_fin = rem_fin_age.max(rem_fin_idle_mono.min(rem_fin_idle_wall));
            delay = fold_min_delay(delay, rem_fin.max(Duration::from_millis(1)));
        }
        delay
    }
}

struct TunIdleWakeResetter {
    wake_hub: Arc<FlowWakeHub>,
}

impl SessionResetter for TunIdleWakeResetter {
    fn reset_sessions(&self) -> usize {
        self.wake_hub.request_full_sweep();
        0
    }

    fn reap_idle_sessions(&self) -> usize {
        self.wake_hub.request_full_sweep();
        0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FourTuple {
    src: SocketAddr,
    dst: SocketAddr,
}

fn fold_min_delay(acc: Option<Duration>, candidate: Duration) -> Option<Duration> {
    Some(match acc {
        Some(prev) => prev.min(candidate),
        None => candidate,
    })
}

fn create_tun_smoltcp_iface(device: &mut VirtualIpDevice, now: SmolInstant) -> Interface {
    let mut iface_cfg = IfaceConfig::new(smoltcp::wire::HardwareAddress::Ip);
    iface_cfg.random_seed = rand::random();
    let gw_v4 = Ipv4Address::new(198, 18, 0, 1);
    let gw_v6 = Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    let mut iface = Interface::new(iface_cfg, device, now);
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(gw_v4), 0));
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(gw_v6), 0));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(gw_v4);
    let _ = iface.routes_mut().add_default_ipv6_route(gw_v6);
    iface
}

/// Self-healing userspace `smoltcp` TCP/IP state owned by the TUN event loop.
/// Isolates unexpected panics inside `smoltcp` via `catch_unwind` and rebuilds the
/// userspace `Interface` + `SocketSet` in-place while keeping the OS TUN session,
/// routes, DNS hijack, and UDP NAT completely alive.
struct TunSmoltcpStack {
    device: VirtualIpDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    flows: HashMap<FourTuple, BridgeFlow>,
    /// Tuples currently in `!established` (`Listen`/`SynReceived`), kept in sync with `flows`
    /// so `reap_reverted_listen_flows()` and `register_syn_flow` operate in O(half_open)
    /// (typically O(1) when steady-state established) instead of scanning all active flows.
    syn_received_flows: HashSet<FourTuple>,
    half_open_count: usize,
    /// Flows touched by an ingress TCP packet, outbound wakeup, or partial drain since the
    /// previous tick so active-packet wakes avoid running `catch_unwind` on untouched idle flows.
    dirty_flows: HashSet<FourTuple>,
    /// Flows currently backpressured on `to_remote_tx` awaiting outbound drain.
    backpressured_flows: HashSet<FourTuple>,
    /// Throttled timestamp of the next full-table idle/deadline sweep (at most every 2s under
    /// continuous traffic, or earlier if a newly-stepped flow has a shorter deadline).
    next_idle_sweep_at: Option<Instant>,
    /// Cached earliest monotonic timeout deadline across all flows from the last full scan
    /// (conservatively shrunk whenever a dirty flow exposes a shorter deadline).
    cached_flow_deadline: Option<Instant>,
    /// Wall-clock epoch ms of the last full sweep so Android AP suspend wakeups trigger an
    /// immediate full sweep even if `CLOCK_MONOTONIC` stayed frozen.
    last_idle_sweep_wall_ms: u64,
    pending_remove_handles: Vec<SocketHandle>,
    panic_recoveries: u64,
}

fn drain_pending_removed_handles(
    sockets: &mut SocketSet<'static>,
    pending_remove_handles: &mut Vec<SocketHandle>,
) {
    for handle in pending_remove_handles.drain(..) {
        sockets.remove(handle);
    }
}

impl TunSmoltcpStack {
    fn new(mtu: usize, egress_tx: mpsc::Sender<Vec<u8>>, now: SmolInstant) -> Self {
        let mut device = VirtualIpDevice {
            mtu: mtu.clamp(1280, 65535),
            rx_queue: VecDeque::with_capacity(512),
            tx_sender: egress_tx,
        };
        let iface = create_tun_smoltcp_iface(&mut device, now);
        Self {
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            flows: HashMap::new(),
            syn_received_flows: HashSet::new(),
            half_open_count: 0,
            dirty_flows: HashSet::new(),
            backpressured_flows: HashSet::new(),
            next_idle_sweep_at: None,
            cached_flow_deadline: None,
            last_idle_sweep_wall_ms: 0,
            pending_remove_handles: Vec::new(),
            panic_recoveries: 0,
        }
    }

    fn insert_flow(&mut self, tuple: FourTuple, flow: BridgeFlow) {
        let is_half_open = !flow.established;
        if let Some(prev) = self.flows.insert(tuple, flow) {
            if self.syn_received_flows.remove(&tuple) {
                self.half_open_count = self.half_open_count.saturating_sub(1);
            }
            prev.task_abort.abort();
        }
        if is_half_open && self.syn_received_flows.insert(tuple) {
            self.half_open_count = self.half_open_count.saturating_add(1);
        }
        self.dirty_flows.insert(tuple);
        debug_assert_eq!(self.half_open_count, self.syn_received_flows.len());
    }

    fn remove_flow(&mut self, tuple: &FourTuple) -> Option<BridgeFlow> {
        let removed = self.flows.remove(tuple)?;
        if self.syn_received_flows.remove(tuple) {
            self.half_open_count = self.half_open_count.saturating_sub(1);
        }
        self.dirty_flows.remove(tuple);
        self.backpressured_flows.remove(tuple);
        if self.flows.is_empty() {
            self.next_idle_sweep_at = None;
            self.cached_flow_deadline = None;
        }
        debug_assert_eq!(self.half_open_count, self.syn_received_flows.len());
        Some(removed)
    }

    fn mark_flow_established(&mut self, tuple: &FourTuple) {
        if self.syn_received_flows.remove(tuple) {
            self.half_open_count = self.half_open_count.saturating_sub(1);
        }
        debug_assert_eq!(self.half_open_count, self.syn_received_flows.len());
    }

    fn mark_dirty(&mut self, tuple: FourTuple) {
        if self.flows.contains_key(&tuple) {
            self.dirty_flows.insert(tuple);
        }
    }

    fn fold_cached_deadline(&mut self, deadline: Instant) {
        self.cached_flow_deadline = Some(match self.cached_flow_deadline {
            Some(prev) => prev.min(deadline),
            None => deadline,
        });
        if let Some(sweep_at) = self.next_idle_sweep_at
            && deadline < sweep_at
        {
            self.next_idle_sweep_at = Some(deadline);
        }
    }

    fn should_run_full_sweep(
        &self,
        now: Instant,
        now_wall_ms: u64,
        force_full_sweep: bool,
    ) -> bool {
        if self.flows.is_empty() {
            return false;
        }
        if force_full_sweep {
            return true;
        }
        if now_wall_ms.saturating_sub(self.last_idle_sweep_wall_ms)
            >= TUN_IDLE_SWEEP_INTERVAL.as_millis() as u64
        {
            return true;
        }
        match self.next_idle_sweep_at {
            None => true,
            Some(sweep_at) => now >= sweep_at,
        }
    }

    fn refresh_full_deadline_cache(&mut self, now: Instant, now_wall_ms: u64) {
        if self.flows.is_empty() {
            self.cached_flow_deadline = None;
            self.next_idle_sweep_at = None;
            self.last_idle_sweep_wall_ms = now_wall_ms;
            return;
        }
        let mut min_delay: Option<Duration> = None;
        for flow in self.flows.values() {
            let send_queue = if flow.fin_started_at.is_some() && flow.pending_tx.is_empty() {
                self.sockets.get::<tcp::Socket>(flow.handle).send_queue()
            } else {
                0
            };
            if let Some(d) = flow.next_timeout_delay(now, now_wall_ms, send_queue) {
                min_delay = fold_min_delay(min_delay, d);
            }
        }
        self.cached_flow_deadline = min_delay.map(|d| now + d);
        let next_sweep_delay = match min_delay {
            Some(d) => TUN_IDLE_SWEEP_INTERVAL.min(d),
            None => TUN_IDLE_SWEEP_INTERVAL,
        };
        self.next_idle_sweep_at = Some(now + next_sweep_delay);
        self.last_idle_sweep_wall_ms = now_wall_ms;
    }

    fn close_all_flows(&mut self) {
        for (_, flow) in self.flows.drain() {
            flow.task_abort.abort();
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.sockets.remove(flow.handle);
            }));
        }
        for handle in self.pending_remove_handles.drain(..) {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.sockets.remove(handle);
            }));
        }
        self.syn_received_flows.clear();
        self.half_open_count = 0;
        self.dirty_flows.clear();
        self.backpressured_flows.clear();
        self.next_idle_sweep_at = None;
        self.cached_flow_deadline = None;
        self.last_idle_sweep_wall_ms = 0;
    }

    fn rebuild_after_panic(
        &mut self,
        stage: &str,
        panic_msg: &str,
        now: SmolInstant,
        hub: &TelemetryHub,
    ) {
        self.panic_recoveries = self.panic_recoveries.saturating_add(1);
        let active_flows = self.flows.len();
        let queued_rx = self.device.rx_queue.len();
        let safe_msg = crate::platform::crash_log::sanitize_crash_text(panic_msg);

        tracing::error!(
            stage,
            recovery_count = self.panic_recoveries,
            active_flows,
            queued_rx,
            panic = %safe_msg,
            "Isolated panic in smoltcp TUN stack; rebuilding userspace Interface and SocketSet"
        );
        hub.push_log(
            "error",
            format!(
                "[TUN] Isolated smoltcp panic at {stage} (recovery #{}, active_flows={active_flows}, queued_rx={queued_rx}): {safe_msg}; rebuilt userspace TCP stack",
                self.panic_recoveries
            ),
        );

        for (_, flow) in self.flows.drain() {
            flow.task_abort.abort();
        }
        self.syn_received_flows.clear();
        self.half_open_count = 0;
        self.dirty_flows.clear();
        self.backpressured_flows.clear();
        self.next_idle_sweep_at = None;
        self.cached_flow_deadline = None;
        self.last_idle_sweep_wall_ms = 0;
        self.pending_remove_handles.clear();
        self.device.rx_queue.clear();

        let old_sockets = std::mem::replace(&mut self.sockets, SocketSet::new(vec![]));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            drop(old_sockets);
        }));

        let fresh_iface = create_tun_smoltcp_iface(&mut self.device, now);
        let old_iface = std::mem::replace(&mut self.iface, fresh_iface);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            drop(old_iface);
        }));
    }

    fn run_guarded<R, F>(
        &mut self,
        stage: &str,
        now: SmolInstant,
        hub: &TelemetryHub,
        f: F,
    ) -> Option<R>
    where
        F: FnOnce(&mut Self) -> R,
    {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(self))) {
            Ok(val) => Some(val),
            Err(payload) => {
                let msg = crate::platform::crash_log::extract_panic_payload(payload.as_ref());
                self.rebuild_after_panic(stage, &msg, now, hub);
                None
            }
        }
    }

    /// Reap any flow whose `smoltcp` TCP socket reverted from `SynReceived` back to
    /// `State::Listen` (e.g. after receiving an in-window TCP `RST` in `SynReceived`,
    /// which clears `tuple = None` per RFC 793). Preserves the Single-Listen Isolation
    /// Invariant in O(half_open) (O(1) when no handshakes are pending) so no stale wildcard
    /// `Listen` socket can ever survive to hijack a subsequent client's `SYN`.
    fn reap_reverted_listen_flows(&mut self) {
        if self.syn_received_flows.is_empty() {
            return;
        }
        let mut reverted_keys = Vec::new();
        for &tuple in &self.syn_received_flows {
            if let Some(flow) = self.flows.get(&tuple)
                && self.sockets.get::<tcp::Socket>(flow.handle).state() == tcp::State::Listen
            {
                reverted_keys.push(tuple);
            }
        }
        for tuple in reverted_keys {
            if let Some(flow) = self.remove_flow(&tuple) {
                flow.task_abort.abort();
                self.sockets.remove(flow.handle);
            }
        }
    }

    fn poll_guarded_result(
        &mut self,
        stage: &str,
        now: SmolInstant,
        hub: &TelemetryHub,
    ) -> Option<PollResult> {
        self.run_guarded(stage, now, hub, |s| {
            let res = s.iface.poll(now, &mut s.device, &mut s.sockets);
            drain_pending_removed_handles(&mut s.sockets, &mut s.pending_remove_handles);
            s.reap_reverted_listen_flows();
            res
        })
    }

    fn poll_guarded(&mut self, stage: &str, now: SmolInstant, hub: &TelemetryHub) -> bool {
        self.poll_guarded_result(stage, now, hub).is_some()
    }

    fn remove_finished_flows(
        &mut self,
        finished_keys: Vec<FourTuple>,
        now: SmolInstant,
        hub: &TelemetryHub,
    ) -> bool {
        if finished_keys.is_empty() {
            return true;
        }
        self.run_guarded("sockets.remove", now, hub, |s| {
            for k in finished_keys {
                if let Some(flow) = s.remove_flow(&k) {
                    if !flow.established {
                        flow.task_abort.abort();
                    }
                    s.sockets.remove(flow.handle);
                }
            }
        })
        .is_some()
    }
}

struct SingleFlowStep {
    finished: bool,
    reap_before_poll: bool,
    has_backpressured_rx: bool,
    has_more_ready_rx: bool,
}

fn step_single_tun_flow(
    sock: &mut tcp::Socket<'static>,
    flow: &mut BridgeFlow,
    now: Instant,
    now_wall: u64,
) -> SingleFlowStep {
    // A passive-open `smoltcp` socket in `SynReceived` that receives an in-window TCP `RST`
    // reverts back to `State::Listen` with `tuple = None` (RFC 793). It cannot emit an RST
    // on `iface.poll.post`; abort its flow task and reap it BEFORE the next `iface.poll()`
    // so it can never hijack a subsequent client's SYN.
    if sock.state() == tcp::State::Listen {
        flow.task_abort.abort();
        return SingleFlowStep {
            finished: true,
            reap_before_poll: true,
            has_backpressured_rx: false,
            has_more_ready_rx: false,
        };
    }

    // If outbound dial or REJECT rule failed, immediately emit TCP RST and reap!
    if flow.remote_failed.load(Ordering::Acquire) {
        sock.abort();
        return SingleFlowStep {
            finished: true,
            reap_before_poll: false,
            has_backpressured_rx: false,
            has_more_ready_rx: false,
        };
    }

    if matches!(
        sock.state(),
        tcp::State::Established | tcp::State::CloseWait
    ) {
        flow.established = true;
    }

    let mut has_backpressured_rx = false;
    let mut has_more_ready_rx = false;

    // Read client bytes from smoltcp ONLY when `to_remote_tx` has both slot and byte capacity,
    // preserving TCP receive-window backpressure inside `smoltcp`'s RX buffer while allocating
    // exact-length chunks (never wasting 32 KiB capacity for small packets).
    if sock.can_recv() {
        if let Some(tx) = &flow.to_remote_tx {
            let mut drained_bytes = 0usize;
            while sock.can_recv() && drained_bytes < TUN_UPLINK_RECV_CHUNK_MAX {
                match tx.try_reserve() {
                    Ok(permit) => {
                        let queue_room = tx.available_bytes_nonblocking();
                        if queue_room == 0 {
                            has_backpressured_rx = true;
                            break;
                        }
                        let max_take = (TUN_UPLINK_RECV_CHUNK_MAX - drained_bytes).min(queue_room);
                        let chunk = sock
                            .recv(|data| {
                                let take = data.len().min(max_take);
                                (take, data[..take].to_vec())
                            })
                            .unwrap_or_default();
                        if chunk.is_empty() {
                            break;
                        }
                        drained_bytes += chunk.len();
                        flow.last_active = now;
                        flow.last_active_wall_ms = now_wall;
                        permit.send(chunk);
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        has_backpressured_rx = true;
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        sock.abort();
                        return SingleFlowStep {
                            finished: true,
                            reap_before_poll: false,
                            has_backpressured_rx: false,
                            has_more_ready_rx: false,
                        };
                    }
                }
            }
            if sock.can_recv() && tx.has_capacity() {
                has_more_ready_rx = true;
            }
        } else {
            while sock.can_recv() {
                let _ = sock.recv(|data| (data.len(), ()));
            }
        }
    }
    if !sock.can_recv() && flow.established && !sock.may_recv() && flow.to_remote_tx.is_some() {
        flow.to_remote_tx.take();
    }

    // Flush any buffered bytes from remote outbound -> smoltcp TX buffer
    if !flow.pending_tx.is_empty() && sock.can_send() {
        let sent = sock.send_slice(&flow.pending_tx).unwrap_or(0);
        if sent > 0 {
            flow.last_active = now;
            flow.last_active_wall_ms = now_wall;
            flow.pending_tx.advance(sent);
        }
    }

    // Read remote outbound bytes -> feed into smoltcp TX buffer
    while flow.pending_tx.is_empty() && sock.can_send() {
        match flow.from_remote_rx.try_recv() {
            Ok(data) => {
                let sent = sock.send_slice(&data).unwrap_or(0);
                if sent > 0 {
                    flow.last_active = now;
                    flow.last_active_wall_ms = now_wall;
                }
                if sent < data.len() {
                    flow.pending_tx.extend_from_slice(&data[sent..]);
                    break;
                }
            }
            Err(mpsc::error::TryRecvError::Empty) => break,
            Err(mpsc::error::TryRecvError::Disconnected) => {
                if !flow.remote_eof {
                    flow.remote_eof = true;
                    flow.fin_started_at.get_or_insert(now);
                    flow.fin_started_wall_ms.get_or_insert(now_wall);
                    sock.close();
                }
                break;
            }
        }
    }

    // Signal `flow_task` when outbound connect exceeds 15s (monotonic or wall-clock)
    // so `ConnectionGuard::record_failed` records the exact dial timeout before RST.
    let _ = flow.notify_dial_timeout_if_needed(now, now_wall);

    // Enforce SYN handshake timeout, hard dial backstop, half-close linger timeout,
    // and idle timeout using both monotonic `Instant` and wall-clock epoch ms
    // (for Android deep sleep).
    if flow.is_timed_out(now, now_wall, sock.send_queue()) {
        flow.task_abort.abort();
        sock.abort();
        return SingleFlowStep {
            finished: true,
            reap_before_poll: false,
            has_backpressured_rx,
            has_more_ready_rx,
        };
    }

    let finished = (flow.established && !sock.is_active())
        || sock.state() == tcp::State::Closed
        || sock.state() == tcp::State::TimeWait
        || sock.state() == tcp::State::Listen;

    SingleFlowStep {
        finished,
        reap_before_poll: sock.state() == tcp::State::Listen,
        has_backpressured_rx,
        has_more_ready_rx,
    }
}

fn step_single_tun_flow_guarded<F>(
    tuple: FourTuple,
    flow: &mut BridgeFlow,
    hub: &TelemetryHub,
    f: F,
) -> SingleFlowStep
where
    F: FnOnce(&mut BridgeFlow) -> SingleFlowStep,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(flow))) {
        Ok(step) => step,
        Err(payload) => {
            let msg = crate::platform::crash_log::sanitize_crash_text(
                &crate::platform::crash_log::extract_panic_payload(payload.as_ref()),
            );
            tracing::error!(
                src = %tuple.src,
                dst = %tuple.dst,
                panic = %msg,
                "Isolated panic in single TUN TCP flow; aborting and reaping flow"
            );
            hub.push_log(
                "error",
                format!(
                    "[TUN] Isolated panic in TCP flow {} -> {}: {msg}; resetting flow",
                    tuple.src, tuple.dst
                ),
            );
            flow.task_abort.abort();
            SingleFlowStep {
                finished: true,
                reap_before_poll: true,
                has_backpressured_rx: false,
                has_more_ready_rx: false,
            }
        }
    }
}

/// Spawn the `smoltcp` userspace `any_ip` transparent TUN stack with:
/// - Event-driven `iface.poll_delay()` + `Notify` wakeups (0 Hz idle polling when inactive!)
/// - Bounded ingress/egress/per-flow channels and TCP window backpressure
/// - IPv4 & IPv6 `any:53` Fake-IP DNS hijack
/// - Stateful multi-datagram IPv4 & IPv6 UDP NAT (`UdpNatManager`) for QUIC/HTTP3/WebRTC
/// - TCP half-close, immediate `RST` on outbound/REJECT failure, and SYN/idle/linger timeouts
/// - `catch_unwind` panic isolation around `smoltcp` polling and per-flow handling
pub fn spawn_userspace_tun(
    mtu: usize,
    router: Arc<RwLock<Arc<Router>>>,
    hub: Arc<TelemetryHub>,
    shutdown: watch::Receiver<bool>,
) -> (VirtualTunHandle, JoinHandle<()>) {
    spawn_userspace_tun_with_ipv6(mtu, router, hub, shutdown, Arc::new(AtomicBool::new(true)))
}

/// Spawn the `smoltcp` userspace `any_ip` transparent TUN stack with a live `ipv6_enabled` gate.
/// When `!ipv6_enabled.load(Ordering::Relaxed)`, inbound IPv6 packets are dropped immediately
/// before DNS hijack, UDP NAT, or `smoltcp` `rx_queue` queueing.
pub fn spawn_userspace_tun_with_ipv6(
    mtu: usize,
    router: Arc<RwLock<Arc<Router>>>,
    hub: Arc<TelemetryHub>,
    shutdown: watch::Receiver<bool>,
    ipv6_enabled: Arc<AtomicBool>,
) -> (VirtualTunHandle, JoinHandle<()>) {
    spawn_userspace_tun_with_options(mtu, router, hub, shutdown, ipv6_enabled, false)
}

/// Spawn the `smoltcp` userspace `any_ip` transparent TUN stack with live `ipv6_enabled` gating
/// and optional `drop_self_pid` loop prevention (enabled for real OS TUN sessions so any leaked
/// packet originating from `rust-clash` itself is dropped immediately instead of self-looping).
pub fn spawn_userspace_tun_with_options(
    mtu: usize,
    router: Arc<RwLock<Arc<Router>>>,
    hub: Arc<TelemetryHub>,
    mut shutdown: watch::Receiver<bool>,
    ipv6_enabled: Arc<AtomicBool>,
    drop_self_pid: bool,
) -> (VirtualTunHandle, JoinHandle<()>) {
    let (ingress_tx, mut ingress_rx) = mpsc::channel::<Vec<u8>>(TUN_PACKET_QUEUE_CAPACITY);
    let (egress_tx, egress_rx) = mpsc::channel::<Vec<u8>>(TUN_PACKET_QUEUE_CAPACITY);

    let task = tokio::spawn(async move {
        let boot = Instant::now();
        let now_smol = || SmolInstant::from_micros(boot.elapsed().as_micros() as i64);

        let mut stack = TunSmoltcpStack::new(mtu, egress_tx.clone(), now_smol());
        let udp_sem = Arc::new(Semaphore::new(MAX_TUN_UDP_INFLIGHT));
        let shutting_down = Arc::new(AtomicBool::new(false));
        let wake_hub = Arc::new(FlowWakeHub::new());
        let _tun_reap_waker: Arc<dyn SessionResetter> = Arc::new(TunIdleWakeResetter {
            wake_hub: Arc::clone(&wake_hub),
        });
        hub.register_session_resetter(Arc::downgrade(&_tun_reap_waker));

        let egress_for_udp = egress_tx.clone();
        let udp_nat = UdpNatManager::new(
            "TUN(smoltcp-UDP)",
            MAX_TUN_UDP_SESSIONS,
            Arc::clone(&hub),
            Arc::new(move |client_src, return_src_target, payload| {
                if let HostName::Ip(src_ip) = return_src_target.host {
                    let reply_src = SocketAddr::new(src_ip, return_src_target.port);
                    if let Some(ip_pkt) = build_ip_udp_packet(reply_src, client_src, &payload) {
                        let _ = egress_for_udp.try_send(ip_pkt);
                    }
                }
            }),
        );

        let mut next_delay: Option<Duration> = None;
        let mut consecutive_zero_delays: u32 = 0;

        loop {
            if *shutdown.borrow() {
                break;
            }

            let mut timer_woke = false;
            if next_delay == Some(Duration::ZERO) {
                if stack.device.tx_sender.is_closed() {
                    break;
                }
                if stack.device.rx_queue.is_empty() && stack.dirty_flows.is_empty() {
                    timer_woke = true;
                }
                if stack.device.tx_sender.capacity() == 0 {
                    consecutive_zero_delays = 0;
                    tokio::select! {
                        biased;
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                break;
                            }
                        }
                        res = stack.device.tx_sender.reserve() => {
                            if res.is_err() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_millis(5)) => {}
                    }
                } else {
                    consecutive_zero_delays = consecutive_zero_delays.saturating_add(1);
                    tokio::task::yield_now().await;
                    if consecutive_zero_delays >= 32 {
                        consecutive_zero_delays = 0;
                        if *shutdown.borrow() || shutdown.has_changed().is_err() {
                            break;
                        }
                    }
                }
            } else {
                consecutive_zero_delays = 0;
                tokio::select! {
                    biased;
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    maybe_pkt = ingress_rx.recv() => {
                        let Some(pkt) = maybe_pkt else {
                            break;
                        };
                        let ts_in = now_smol();
                        let _ = stack.run_guarded("ingress_packet", ts_in, &hub, |s| {
                            handle_ingress_packet(
                                pkt,
                                &ipv6_enabled,
                                drop_self_pid,
                                &shutting_down,
                                ts_in,
                                s,
                                &egress_tx,
                                &udp_sem,
                                &udp_nat,
                                &wake_hub,
                                &router,
                                &hub,
                            );
                        });
                        for _ in 0..256 {
                            if *shutdown.borrow()
                                || stack.device.rx_queue.len() >= TUN_DEVICE_RX_MAX_PACKETS
                            {
                                break;
                            }
                            match ingress_rx.try_recv() {
                                Ok(more) => {
                                    let ts_more = now_smol();
                                    let ok = stack
                                        .run_guarded("ingress_packet", ts_more, &hub, |s| {
                                            handle_ingress_packet(
                                                more,
                                                &ipv6_enabled,
                                                drop_self_pid,
                                                &shutting_down,
                                                ts_more,
                                                s,
                                                &egress_tx,
                                                &udp_sem,
                                                &udp_nat,
                                                &wake_hub,
                                                &router,
                                                &hub,
                                            );
                                        })
                                        .is_some();
                                    if !ok {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                    _ = wake_hub.notified() => {}
                    _ = async {
                        match next_delay {
                            Some(d) => tokio::time::sleep(d).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        timer_woke = true;
                    }
                }
            }

            let resetter_forced_sweep =
                wake_hub.drain_ready_into(&mut stack.dirty_flows, &stack.flows);

            let ts = now_smol();
            let Some(pre_poll_result) = stack.poll_guarded_result("iface.poll.pre", ts, &hub)
            else {
                next_delay = None;
                continue;
            };

            let now = Instant::now();
            let now_wall = TelemetryHub::now_ms();
            let rx_drained = stack.device.rx_queue.is_empty();
            let force_full_sweep = resetter_forced_sweep
                || (timer_woke && pre_poll_result == PollResult::SocketStateChanged);
            let run_full_sweep = stack.should_run_full_sweep(now, now_wall, force_full_sweep);

            let mut finished_keys = Vec::new();
            let mut immediate_remove_keys = Vec::new();
            let mut newly_established_keys = Vec::new();
            let mut more_ready_keys = Vec::new();
            let mut has_more_ready_rx = false;
            let mut dirty_min_deadline: Option<Instant> = None;

            if run_full_sweep {
                if rx_drained {
                    stack.dirty_flows.clear();
                }
                stack.backpressured_flows.clear();
                let sockets = &mut stack.sockets;
                let backpressured_flows = &mut stack.backpressured_flows;
                for (tuple, flow) in stack.flows.iter_mut() {
                    let was_established = flow.established;
                    let step = step_single_tun_flow_guarded(*tuple, flow, &hub, |flow| {
                        let sock = sockets.get_mut::<tcp::Socket>(flow.handle);
                        step_single_tun_flow(sock, flow, now, now_wall)
                    });
                    if !was_established && flow.established {
                        newly_established_keys.push(*tuple);
                    }
                    if step.has_backpressured_rx && !step.finished && !step.reap_before_poll {
                        backpressured_flows.insert(*tuple);
                    }
                    if step.has_more_ready_rx && !step.finished && !step.reap_before_poll {
                        has_more_ready_rx = true;
                        more_ready_keys.push(*tuple);
                    }
                    if step.reap_before_poll {
                        immediate_remove_keys.push(*tuple);
                    } else if step.finished {
                        finished_keys.push(*tuple);
                    }
                }
            } else {
                let to_step: Vec<FourTuple> = if rx_drained {
                    if timer_woke && !stack.backpressured_flows.is_empty() {
                        stack
                            .dirty_flows
                            .extend(stack.backpressured_flows.iter().copied());
                    }
                    stack.dirty_flows.drain().collect()
                } else {
                    let mut keys: Vec<FourTuple> = stack.dirty_flows.iter().copied().collect();
                    if timer_woke && !stack.backpressured_flows.is_empty() {
                        for &tuple in &stack.backpressured_flows {
                            if !stack.dirty_flows.contains(&tuple) {
                                keys.push(tuple);
                            }
                        }
                    }
                    keys
                };

                let sockets = &mut stack.sockets;
                let backpressured_flows = &mut stack.backpressured_flows;
                for tuple in to_step {
                    let Some(flow) = stack.flows.get_mut(&tuple) else {
                        continue;
                    };
                    let was_established = flow.established;
                    let step = step_single_tun_flow_guarded(tuple, flow, &hub, |flow| {
                        let sock = sockets.get_mut::<tcp::Socket>(flow.handle);
                        step_single_tun_flow(sock, flow, now, now_wall)
                    });
                    if !was_established && flow.established {
                        newly_established_keys.push(tuple);
                    }
                    if step.reap_before_poll {
                        backpressured_flows.remove(&tuple);
                        immediate_remove_keys.push(tuple);
                    } else if step.finished {
                        backpressured_flows.remove(&tuple);
                        finished_keys.push(tuple);
                    } else {
                        if step.has_backpressured_rx {
                            backpressured_flows.insert(tuple);
                        } else {
                            backpressured_flows.remove(&tuple);
                        }
                        if step.has_more_ready_rx {
                            has_more_ready_rx = true;
                            more_ready_keys.push(tuple);
                        }
                        let send_queue =
                            if flow.fin_started_at.is_some() && flow.pending_tx.is_empty() {
                                sockets.get::<tcp::Socket>(flow.handle).send_queue()
                            } else {
                                0
                            };
                        if let Some(d) = flow.next_timeout_delay(now, now_wall, send_queue) {
                            let dl = now + d;
                            dirty_min_deadline = Some(match dirty_min_deadline {
                                Some(prev) => prev.min(dl),
                                None => dl,
                            });
                        }
                    }
                }
            }

            for tuple in newly_established_keys {
                stack.mark_flow_established(&tuple);
            }
            for tuple in more_ready_keys {
                stack.dirty_flows.insert(tuple);
            }
            if let Some(dl) = dirty_min_deadline {
                stack.fold_cached_deadline(dl);
            }

            // Reap any panicked or Listen-reverted socket BEFORE `iface.poll.post` so it
            // cannot fault `smoltcp` or hijack a subsequent SYN.
            if !stack.remove_finished_flows(immediate_remove_keys, now_smol(), &hub) {
                next_delay = None;
                continue;
            }

            // Flush any segments (SYN-ACK, PSH, FIN, or RST from `sock.abort()`) BEFORE removing
            // finished sockets from `SocketSet`, so aborted sockets actually emit their TCP RST!
            let ts_after = now_smol();
            if !stack.poll_guarded("iface.poll.post", ts_after, &hub) {
                next_delay = None;
                continue;
            }

            if !stack.remove_finished_flows(finished_keys, ts_after, &hub) {
                next_delay = None;
                continue;
            }

            // Compute exact event-driven next sleep deadline (`None` = 0 Hz pure idle wait!).
            // Full flow-table deadline scans run only on throttled/forced full sweeps; active
            // packet wakes reuse `cached_flow_deadline` in O(1).
            let Some(computed_delay) =
                stack.run_guarded("schedule_next_delay", ts_after, &hub, |s| {
                    let mut delay = s
                        .iface
                        .poll_delay(ts_after, &s.sockets)
                        .map(|d| Duration::from_micros(d.total_micros()));

                    if !s.device.rx_queue.is_empty() || has_more_ready_rx {
                        return Some(Duration::ZERO);
                    }

                    if !s.backpressured_flows.is_empty() {
                        delay = fold_min_delay(delay, Duration::from_millis(5));
                    }

                    let check_now = Instant::now();
                    if run_full_sweep {
                        let check_now_wall = TelemetryHub::now_ms();
                        s.refresh_full_deadline_cache(check_now, check_now_wall);
                    }
                    if let Some(deadline) = s.cached_flow_deadline {
                        let rem = deadline
                            .saturating_duration_since(check_now)
                            .max(Duration::from_millis(1));
                        delay = fold_min_delay(delay, rem);
                    }
                    delay
                })
            else {
                next_delay = None;
                continue;
            };
            next_delay = computed_delay;
        }

        shutting_down.store(true, Ordering::Release);
        udp_sem.close();
        stack.close_all_flows();
        let _ = udp_nat.shutdown();
    });

    (
        VirtualTunHandle {
            ingress_tx,
            egress_rx,
        },
        task,
    )
}

/// Returns `true` for L3 IPv4 packets that must never be NAT-forwarded or proxied through a TUN
/// adapter (multicast `224.0.0.0/4` such as mDNS/LLMNR/SSDP, limited broadcast `255.255.255.255`,
/// link-local `169.254.0.0/16`, or unspecified `0.0.0.0`), preventing Windows/OS TUN multicast
/// self-amplification storms.
pub(crate) fn should_drop_tun_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr) -> bool {
    dst.is_multicast()
        || dst.is_broadcast()
        || dst.is_unspecified()
        || dst.is_link_local()
        || src.is_multicast()
        || src.is_broadcast()
        || src.is_unspecified()
}

/// Returns `true` for L3 IPv6 packets that must never be NAT-forwarded or proxied through a TUN
/// adapter (multicast `ff00::/8`, link-local `fe80::/10`, or unspecified `::`).
pub(crate) fn should_drop_tun_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr) -> bool {
    let is_v6_link_local = |ip: Ipv6Addr| (ip.segments()[0] & 0xffc0) == 0xfe80;
    dst.is_multicast()
        || dst.is_unspecified()
        || is_v6_link_local(dst)
        || src.is_multicast()
        || src.is_unspecified()
}

fn is_self_process_socket(transport: SocketTransport, local_addr: SocketAddr) -> bool {
    crate::platform::process::find_local_process_nonblocking(transport, local_addr)
        .is_some_and(|info| info.pid == std::process::id())
}

#[allow(clippy::too_many_arguments)]
fn process_isolated_tcp_syn(
    pkt: Vec<u8>,
    tuple: FourTuple,
    listen_ip: IpAddress,
    fast_reject: bool,
    drop_self_pid: bool,
    now: SmolInstant,
    stack: &mut TunSmoltcpStack,
    wake_hub: &Arc<FlowWakeHub>,
    router: &Arc<RwLock<Arc<Router>>>,
    hub: &Arc<TelemetryHub>,
) {
    // 1. Drain any queued non-SYN packets first so `rx_queue` is empty and zero
    //    wildcard `Listen` sockets exist before handling this SYN.
    if !stack.device.rx_queue.is_empty() {
        let _ = stack.iface.poll(now, &mut stack.device, &mut stack.sockets);
        drain_pending_removed_handles(&mut stack.sockets, &mut stack.pending_remove_handles);
    }
    // 2. Sweep any flow whose socket reverted from `SynReceived` back to `State::Listen`
    //    (e.g. from an in-window TCP `RST` drained in step 1 or an earlier poll) BEFORE
    //    entering either `fast_reject` or `register_syn_flow`.
    stack.reap_reverted_listen_flows();

    if !stack.device.rx_queue.is_empty() || stack.device.rx_queue.len() >= TUN_DEVICE_RX_MAX_PACKETS
    {
        return;
    }

    if fast_reject {
        // Zero `Listen` sockets exist right now -> `smoltcp` emits immediate `TCP RST|ACK`
        // with zero chance of hijacking an accepted SYN's wildcard `Listen` socket.
        stack.device.rx_queue.push_back(pkt);
        let _ = stack.iface.poll(now, &mut stack.device, &mut stack.sockets);
        drain_pending_removed_handles(&mut stack.sockets, &mut stack.pending_remove_handles);
        stack.reap_reverted_listen_flows();
        if !stack.device.rx_queue.is_empty() {
            let _ = stack.device.rx_queue.pop_back();
        }
        return;
    }

    // Per-SYN Single-Listen Isolation Invariant: create at most ONE wildcard `Listen` socket
    // for this SYN, immediately feed only this SYN into `iface.poll()`, and verify it bound.
    let newly_registered = if !stack.flows.contains_key(&tuple) {
        register_syn_flow(
            tuple,
            listen_ip,
            drop_self_pid,
            stack,
            wake_hub,
            router,
            hub,
        )
    } else {
        stack.mark_dirty(tuple);
        None
    };

    stack.device.rx_queue.push_back(pkt);
    let _ = stack.iface.poll(now, &mut stack.device, &mut stack.sockets);
    drain_pending_removed_handles(&mut stack.sockets, &mut stack.pending_remove_handles);

    // If concurrent egress saturation prevented `smoltcp` from consuming the SYN, pop it.
    if !stack.device.rx_queue.is_empty() {
        let _ = stack.device.rx_queue.pop_back();
    }

    // If `smoltcp` rejected or did not consume the SYN, tear down the still-`Listen` socket
    // immediately so zero orphan wildcard `Listen` sockets can survive to hijack future SYNs.
    if let Some(handle) = newly_registered
        && stack.sockets.get::<tcp::Socket>(handle).state() == tcp::State::Listen
    {
        if let Some(flow) = stack.remove_flow(&tuple) {
            flow.task_abort.abort();
        }
        stack.sockets.remove(handle);
    }
    stack.reap_reverted_listen_flows();
}

#[allow(clippy::too_many_arguments)]
fn handle_ingress_packet(
    pkt: Vec<u8>,
    ipv6_enabled: &Arc<AtomicBool>,
    drop_self_pid: bool,
    shutting_down: &Arc<AtomicBool>,
    now: SmolInstant,
    stack: &mut TunSmoltcpStack,
    egress_tx: &mpsc::Sender<Vec<u8>>,
    udp_sem: &Arc<Semaphore>,
    udp_nat: &Arc<UdpNatManager>,
    wake_hub: &Arc<FlowWakeHub>,
    router: &Arc<RwLock<Arc<Router>>>,
    hub: &Arc<TelemetryHub>,
) {
    if pkt.is_empty() {
        return;
    }
    let ip_ver = pkt[0] >> 4;
    match ip_ver {
        4 => {
            let Ok(ip4) = Ipv4Packet::new_checked(&pkt) else {
                return;
            };
            if ip4.frag_offset() != 0 || ip4.more_frags() {
                return;
            }
            let src_v4: Ipv4Addr = ip4.src_addr();
            let dst_v4: Ipv4Addr = ip4.dst_addr();
            if should_drop_tun_ipv4_packet(src_v4, dst_v4) {
                return;
            }
            match ip4.next_header() {
                IpProtocol::Udp => {
                    if let Ok(udp) = UdpPacket::new_checked(ip4.payload())
                        && udp.verify_checksum(&IpAddress::Ipv4(src_v4), &IpAddress::Ipv4(dst_v4))
                    {
                        // Ignore empty 0-byte UDP datagrams (e.g. OS/SDK route reachability probes
                        // like `8.8.8.8:65535`) so they never open pointless proxy UDP NAT tunnels.
                        if udp.payload().is_empty() {
                            return;
                        }
                        let src_port = udp.src_port();
                        let dst_port = udp.dst_port();
                        let dst_sock = SocketAddr::new(IpAddr::V4(dst_v4), dst_port);
                        let hijack_dns = dst_port == 53 && router.read().tun_dns_hijack();
                        let mut is_unmapped_fake = !hijack_dns
                            && router
                                .read()
                                .dns()
                                .is_unmapped_fake_ip(&TargetAddr::from(dst_sock));
                        if is_unmapped_fake
                            && let crate::inbound::sniff::SniffOutcome::Domain(domain) =
                                crate::inbound::sniff::sniff_quic_initial_sni(udp.payload())
                        {
                            let _ = router
                                .read()
                                .dns()
                                .recover_unmapped_fake_ip(dst_v4, &domain);
                            is_unmapped_fake = false;
                        }
                        if !is_unmapped_fake {
                            let payload = udp.payload().to_vec();
                            spawn_tun_udp_handler(
                                SocketAddr::new(IpAddr::V4(src_v4), src_port),
                                dst_sock,
                                payload,
                                drop_self_pid,
                                shutting_down,
                                egress_tx,
                                udp_sem,
                                udp_nat,
                                router,
                            );
                            return;
                        }
                        // Unmapped Fake-IP UDP (non-hijacked, non-QUIC-Initial): fall through to `device.rx_queue` so
                        // `smoltcp` `iface.poll()` immediately emits `ICMPv4 Destination Unreachable (PortUnreachable)`!
                    } else {
                        return;
                    }
                }
                IpProtocol::Tcp => {
                    if let Ok(tcp_pkt) = TcpPacket::new_checked(ip4.payload()) {
                        let tuple = FourTuple {
                            src: SocketAddr::new(IpAddr::V4(src_v4), tcp_pkt.src_port()),
                            dst: SocketAddr::new(IpAddr::V4(dst_v4), tcp_pkt.dst_port()),
                        };
                        if tcp_pkt.syn() && !tcp_pkt.ack() && !tcp_pkt.rst() {
                            if !ip4.verify_checksum()
                                || !tcp_pkt.verify_checksum(
                                    &IpAddress::Ipv4(src_v4),
                                    &IpAddress::Ipv4(dst_v4),
                                )
                            {
                                return;
                            }
                            process_isolated_tcp_syn(
                                pkt,
                                tuple,
                                IpAddress::Ipv4(dst_v4),
                                false,
                                drop_self_pid,
                                now,
                                stack,
                                wake_hub,
                                router,
                                hub,
                            );
                            return;
                        }
                        stack.mark_dirty(tuple);
                    }
                }
                _ => {}
            }
        }
        6 => {
            if !ipv6_enabled.load(Ordering::Relaxed) {
                return;
            }
            let Ok(ip6) = Ipv6Packet::new_checked(&pkt) else {
                return;
            };
            let src_v6: Ipv6Addr = ip6.src_addr();
            let dst_v6: Ipv6Addr = ip6.dst_addr();
            if should_drop_tun_ipv6_packet(src_v6, dst_v6) {
                return;
            }
            // Mirror `smoltcp::iface::Interface::process_ipv6` by unwrapping a single
            // IPv6 `HopByHop` extension header so crafted HopByHop-wrapped TCP SYNs cannot
            // bypass `process_isolated_tcp_syn` and enter `rx_queue`.
            let (ip6_next_header, ip6_payload) = if ip6.next_header() == IpProtocol::HopByHop {
                let Ok(ext_hdr) = smoltcp::wire::Ipv6ExtHeader::new_checked(ip6.payload()) else {
                    return;
                };
                let Ok(ext_repr) = smoltcp::wire::Ipv6ExtHeaderRepr::parse(&ext_hdr) else {
                    return;
                };
                let Some(rest) = ip6
                    .payload()
                    .get(ext_repr.header_len() + ext_repr.data.len()..)
                else {
                    return;
                };
                (ext_repr.next_header, rest)
            } else {
                (ip6.next_header(), ip6.payload())
            };
            match ip6_next_header {
                IpProtocol::Udp => {
                    let Ok(udp) = UdpPacket::new_checked(ip6_payload) else {
                        return;
                    };
                    if !udp.verify_checksum(&IpAddress::Ipv6(src_v6), &IpAddress::Ipv6(dst_v6)) {
                        return;
                    }
                    // Ignore empty 0-byte UDP datagrams (e.g. OS/SDK route reachability probes
                    // like `[2000::]:65535`) so they never open pointless proxy UDP NAT tunnels.
                    if udp.payload().is_empty() {
                        return;
                    }
                    let src_port = udp.src_port();
                    let dst_port = udp.dst_port();
                    let src_addr = SocketAddr::new(IpAddr::V6(src_v6), src_port);
                    let dst_sock = SocketAddr::new(IpAddr::V6(dst_v6), dst_port);
                    let hijack_dns = dst_port == 53 && router.read().tun_dns_hijack();
                    let mut is_unmapped_fake = !hijack_dns
                        && router
                            .read()
                            .dns()
                            .is_unmapped_fake_ip(&TargetAddr::from(dst_sock));
                    if is_unmapped_fake
                        && let Some(mapped_v4) = dst_v6.to_ipv4_mapped()
                        && let crate::inbound::sniff::SniffOutcome::Domain(domain) =
                            crate::inbound::sniff::sniff_quic_initial_sni(udp.payload())
                    {
                        let _ = router
                            .read()
                            .dns()
                            .recover_unmapped_fake_ip(mapped_v4, &domain);
                        is_unmapped_fake = false;
                    }
                    let fast_reject = !hijack_dns
                        && !is_unmapped_fake
                        && should_fast_reject_unreachable_direct_ipv6_udp(
                            src_addr,
                            dst_v6,
                            dst_port,
                            udp.payload(),
                            router,
                        );
                    if !is_unmapped_fake && !fast_reject {
                        let payload = udp.payload().to_vec();
                        spawn_tun_udp_handler(
                            src_addr,
                            dst_sock,
                            payload,
                            drop_self_pid,
                            shutting_down,
                            egress_tx,
                            udp_sem,
                            udp_nat,
                            router,
                        );
                        return;
                    }
                    // Unreachable global-unicast DIRECT IPv6 UDP or unmapped Fake-IP UDP (non-53):
                    // fall through to `device.rx_queue` so `smoltcp` `iface.poll()` immediately emits
                    // `ICMPv6 Destination Unreachable (PortUnreachable)` back to `egress_tx`!
                }
                IpProtocol::Tcp => {
                    if let Ok(tcp_pkt) = TcpPacket::new_checked(ip6_payload) {
                        let src_addr = SocketAddr::new(IpAddr::V6(src_v6), tcp_pkt.src_port());
                        let dst_port = tcp_pkt.dst_port();
                        let tuple = FourTuple {
                            src: src_addr,
                            dst: SocketAddr::new(IpAddr::V6(dst_v6), dst_port),
                        };
                        if tcp_pkt.syn() && !tcp_pkt.ack() && !tcp_pkt.rst() {
                            if !tcp_pkt
                                .verify_checksum(&IpAddress::Ipv6(src_v6), &IpAddress::Ipv6(dst_v6))
                            {
                                return;
                            }
                            let fast_reject = should_fast_reject_unreachable_direct_ipv6(
                                src_addr,
                                dst_v6,
                                dst_port,
                                SocketTransport::Tcp,
                                router,
                            );
                            process_isolated_tcp_syn(
                                pkt,
                                tuple,
                                IpAddress::Ipv6(dst_v6),
                                fast_reject,
                                drop_self_pid,
                                now,
                                stack,
                                wake_hub,
                                router,
                                hub,
                            );
                            return;
                        }
                        stack.mark_dirty(tuple);
                    }
                }
                _ => {}
            }
        }
        _ => return,
    }

    if stack.device.rx_queue.len() < TUN_DEVICE_RX_MAX_PACKETS {
        stack.device.rx_queue.push_back(pkt);
    }
}

fn should_fast_reject_unreachable_direct_ipv6(
    src_addr: SocketAddr,
    dst_v6: Ipv6Addr,
    dst_port: u16,
    transport: SocketTransport,
    router_slot: &RwLock<Arc<Router>>,
) -> bool {
    if !crate::platform::socket_protect::is_global_unicast_ipv6(dst_v6)
        || crate::platform::socket_protect::is_direct_ipv6_reachable()
    {
        return false;
    }
    let current_router = Arc::clone(&router_slot.read());
    if (dst_port == 53 && current_router.tun_dns_hijack())
        || current_router.dns().is_fake_ip(IpAddr::V6(dst_v6))
    {
        return false;
    }
    current_router.will_route_ip_direct(
        src_addr,
        transport,
        SocketAddr::new(IpAddr::V6(dst_v6), dst_port),
    )
}

/// Evaluate whether an IPv6 UDP datagram on an IPv4-only physical network (`!is_direct_ipv6_reachable`)
/// should be fast-rejected via `smoltcp` ICMPv6 `PortUnreachable`.
///
/// When QUIC Initial SNI sniffing extracts a domain:
/// - If the sniffed domain itself synchronously routes `DIRECT` (e.g. `GeoSite(cn) -> DIRECT` for
///   domestic QUIC endpoints like `shquic.weixin.qq.com`), fast-reject immediately regardless of
///   whether the raw IPv6 matched `GeoIP(CN)` so the app falls back to IPv4 on packet #1.
/// - If the sniffed domain routes `PROXY` (or requires async GeoIP resolution), exempt it so
///   `spawn_tun_udp_handler` can route via `PROXY` or perform full async resolution (with an
///   async ICMPv6 `PortUnreachable` safety net if async routing still ends up on `DIRECT`).
fn should_fast_reject_unreachable_direct_ipv6_udp(
    src_addr: SocketAddr,
    dst_v6: Ipv6Addr,
    dst_port: u16,
    udp_payload: &[u8],
    router_slot: &RwLock<Arc<Router>>,
) -> bool {
    if !crate::platform::socket_protect::is_global_unicast_ipv6(dst_v6)
        || crate::platform::socket_protect::is_direct_ipv6_reachable()
    {
        return false;
    }
    let current_router = Arc::clone(&router_slot.read());
    if (dst_port == 53 && current_router.tun_dns_hijack())
        || current_router.dns().is_fake_ip(IpAddr::V6(dst_v6))
    {
        return false;
    }
    if current_router
        .sniffer()
        .should_sniff_real_ip_udp(IpAddr::V6(dst_v6), dst_port)
        && let crate::inbound::sniff::SniffOutcome::Domain(domain) =
            crate::inbound::sniff::sniff_quic_initial_sni(udp_payload)
        && let Ok(domain_target) = TargetAddr::new_domain(domain, dst_port)
    {
        return current_router.will_route_target_direct(
            src_addr,
            SocketTransport::Udp,
            &domain_target,
        );
    }
    current_router.will_route_ip_direct(
        src_addr,
        SocketTransport::Udp,
        SocketAddr::new(IpAddr::V6(dst_v6), dst_port),
    )
}

fn truncate_tun_udp_dns_response(req: &[u8], dns_resp: Vec<u8>) -> Vec<u8> {
    let max_udp = crate::dns::wire::extract_edns0_udp_payload_size(req);
    if dns_resp.len() <= max_udp {
        return dns_resp;
    }
    if let Ok(qp) = crate::dns::wire::DnsQueryPacket::parse(req) {
        return crate::dns::wire::build_truncated_dns_header(req, &qp);
    }
    if dns_resp.len() >= 12 {
        let mut hdr = dns_resp[..12].to_vec();
        hdr[2] |= 0x82; // QR=1, TC=1
        hdr[4..12].fill(0); // QDCOUNT=0, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
        return hdr;
    }
    dns_resp
}

#[allow(clippy::too_many_arguments)]
fn spawn_tun_udp_handler(
    src: SocketAddr,
    dst: SocketAddr,
    payload: Vec<u8>,
    drop_self_pid: bool,
    shutting_down: &Arc<AtomicBool>,
    egress_tx: &mpsc::Sender<Vec<u8>>,
    udp_sem: &Arc<Semaphore>,
    udp_nat: &Arc<UdpNatManager>,
    router: &Arc<RwLock<Arc<Router>>>,
) {
    if shutting_down.load(Ordering::Acquire) {
        return;
    }
    let current_router = Arc::clone(&router.read());
    let hijack_dns = dst.port() == 53 && current_router.tun_dns_hijack();
    let payload = if !hijack_dns {
        let epoch = current_router.epoch();
        match udp_nat.try_send_fast(src, dst, epoch, payload) {
            Ok(()) => return,
            Err(payload) => payload,
        }
    } else {
        payload
    };

    let Ok(permit) = Arc::clone(udp_sem).try_acquire_owned() else {
        return;
    };
    let egress = egress_tx.clone();
    let nat = Arc::clone(udp_nat);
    let shutting_down_task = Arc::clone(shutting_down);

    tokio::spawn(async move {
        let _permit = permit;
        // 1. Prevent any OS-level TUN routing loop caused by our own process's outbound sockets,
        //    including our own outbound UDP `:53` DNS queries before `:53` hijack!
        if drop_self_pid && is_self_process_socket(SocketTransport::Udp, src) {
            tracing::debug!(
                %src,
                %dst,
                "Dropped self-originated UDP packet entering OS TUN to prevent routing loop"
            );
            return;
        }

        // 2. Port 53 (`any:53`) Fake-IP DNS Hijack across both IPv4 and IPv6 when `tun.dns_hijack` is active!
        if hijack_dns {
            if let Ok(dns_resp) = current_router.dns().handle_dns_packet(&payload).await {
                let wire_out = truncate_tun_udp_dns_response(&payload, dns_resp);
                if let Some(ip_pkt) = build_ip_udp_packet(dst, src, &wire_out) {
                    let _ = egress.send(ip_pkt).await;
                }
            }
            return;
        }

        // 3. General non-53 UDP datagram stateful NAT session forwarding (with QUIC Initial SNI sniffing)!
        let route_epoch = current_router.epoch();
        let raw_target = TargetAddr::from(dst);
        let resolved = crate::inbound::udp_nat::route_udp_datagram_with_quic_sniff(
            &current_router,
            src,
            &raw_target,
            &payload,
        )
        .await;
        if shutting_down_task.load(Ordering::Acquire) {
            return;
        }
        // Layer-2 async safety net: if full async routing (e.g. GeoIP resolution on a sniffed
        // QUIC domain) still routed a global-unicast raw IPv6 UDP target to `DIRECT` on an
        // IPv4-only physical link, immediately emit `ICMPv6 Destination Unreachable (PortUnreachable)`
        // instead of opening a doomed `DirectUdpSession` that fails with `ENETUNREACH (os error 101)`.
        if resolved.decision.outbound.exit_category() == "DIRECT"
            && resolved.decision.restored_from_fake_ip.is_none()
            && !crate::platform::socket_protect::is_direct_ipv6_reachable()
            && let (IpAddr::V6(src_v6), Some(IpAddr::V6(dst_v6))) =
                (src.ip(), resolved.dial_target.host.as_ip())
            && crate::platform::socket_protect::is_global_unicast_ipv6(dst_v6)
        {
            if let Some(icmp_pkt) = build_ipv6_udp_port_unreachable_packet(
                src_v6,
                src.port(),
                dst_v6,
                dst.port(),
                &payload,
            ) {
                let _ = egress.send(icmp_pkt).await;
            }
            return;
        }
        nat.send_datagram_with_options(
            src,
            raw_target,
            resolved.decision.restored_from_fake_ip,
            resolved.decision.target,
            resolved.dial_target,
            &resolved.decision.rule_type,
            &resolved.decision.rule_payload,
            resolved.decision.chains,
            resolved.decision.outbound,
            payload,
            route_epoch,
            resolved.sniffed,
        )
        .await;
        if shutting_down_task.load(Ordering::Acquire) {
            let _ = nat.shutdown();
        }
    });
}

/// Pick the single stalest established, remote-connected flow whose effective idle age
/// (monotonic or wall-clock) exceeds `TCP_PRESSURE_EVICT_IDLE_AGE` for LRU eviction when the
/// TUN TCP flow table reaches `MAX_TUN_TCP_FLOWS`.
fn select_pressure_eviction_candidate(
    flows: &HashMap<FourTuple, BridgeFlow>,
    now: Instant,
    now_wall_ms: u64,
) -> Option<FourTuple> {
    flows
        .iter()
        .filter(|(_, f)| f.established && f.remote_connected.load(Ordering::Acquire))
        .filter_map(|(tuple, f)| {
            let idle = f.effective_idle_duration(now, now_wall_ms);
            (idle > TCP_PRESSURE_EVICT_IDLE_AGE).then_some((*tuple, idle))
        })
        .max_by_key(|(_, idle)| *idle)
        .map(|(tuple, _)| tuple)
}

#[allow(clippy::too_many_arguments)]
fn register_syn_flow(
    tuple: FourTuple,
    listen_ip: IpAddress,
    drop_self_pid: bool,
    stack: &mut TunSmoltcpStack,
    wake_hub: &Arc<FlowWakeHub>,
    router: &Arc<RwLock<Arc<Router>>>,
    hub: &Arc<TelemetryHub>,
) -> Option<SocketHandle> {
    if stack.flows.contains_key(&tuple) {
        return None;
    }
    let now = Instant::now();
    let now_wall = TelemetryHub::now_ms();
    if stack.half_open_count >= MAX_HALF_OPEN_SYN_FLOWS
        && let Some(oldest_tuple) = stack
            .syn_received_flows
            .iter()
            .filter_map(|k| stack.flows.get(k).map(|f| (*k, f.created_at)))
            .min_by_key(|(_, created_at)| *created_at)
            .map(|(k, _)| k)
        && let Some(evicted) = stack.remove_flow(&oldest_tuple)
    {
        evicted.task_abort.abort();
        let evicted_sock = stack.sockets.get_mut::<tcp::Socket>(evicted.handle);
        evicted_sock.abort();
        // Defer `sockets.remove` until immediately after the next `iface.poll()` emits TCP RST.
        stack.pending_remove_handles.push(evicted.handle);
    }
    if stack.flows.len() >= MAX_TUN_TCP_FLOWS {
        if let Some(evict_tuple) = select_pressure_eviction_candidate(&stack.flows, now, now_wall)
            && let Some(evicted) = stack.remove_flow(&evict_tuple)
        {
            evicted.task_abort.abort();
            let evicted_sock = stack.sockets.get_mut::<tcp::Socket>(evicted.handle);
            evicted_sock.abort();
            // Defer `sockets.remove` until immediately after the next `iface.poll()` emits TCP RST.
            stack.pending_remove_handles.push(evicted.handle);
        } else {
            return None;
        }
    }

    let rx_buf = tcp::SocketBuffer::new(vec![0u8; TUN_TCP_SOCKET_BUF_SIZE]);
    let tx_buf = tcp::SocketBuffer::new(vec![0u8; TUN_TCP_SOCKET_BUF_SIZE]);
    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
    sock.set_nagle_enabled(false);
    // Local `tun0`-only keep-alive (120s) and timeout (180s): reduces light-idle timer wakeups
    // without touching WAN NAT keepalive semantics (handled by outbound OS TCP sockets).
    sock.set_timeout(Some(SmolDuration::from_secs(
        TUN_SMOLTCP_TCP_TIMEOUT.as_secs(),
    )));
    sock.set_keep_alive(Some(SmolDuration::from_secs(
        TUN_SMOLTCP_TCP_KEEPALIVE.as_secs(),
    )));
    if sock
        .listen(IpListenEndpoint {
            addr: Some(listen_ip),
            port: tuple.dst.port(),
        })
        .is_err()
    {
        return None;
    }
    let handle = stack.sockets.add(sock);

    let (to_remote_tx, mut to_remote_rx) =
        flow_stream_channel(TUN_FLOW_STREAM_CAPACITY, TUN_FLOW_MAX_QUEUED_BYTES);
    let (from_remote_tx, from_remote_rx) =
        flow_stream_channel(TUN_FLOW_STREAM_CAPACITY, TUN_FLOW_MAX_QUEUED_BYTES);
    let (bridge_closed_tx, bridge_closed_rx) = watch::channel(());
    let remote_connected = Arc::new(AtomicBool::new(false));
    let remote_connected_task = Arc::clone(&remote_connected);
    let dial_timeout_notify = Arc::new(Notify::new());
    let dial_timeout_task = Arc::clone(&dial_timeout_notify);
    let remote_failed = Arc::new(AtomicBool::new(false));
    let remote_failed_task = Arc::clone(&remote_failed);
    let wake_task = Arc::clone(wake_hub);
    let flow_created_at = now;
    let flow_created_wall_ms = now_wall;

    let current_router = Arc::clone(&router.read());
    let hub_clone = Arc::clone(hub);
    let flow_task = tokio::spawn(async move {
        // Prevent any OS-level TUN routing loop caused by our own process's outbound TCP sockets,
        // including our own outbound TCP `:53` DNS queries before `:53` hijack!
        if drop_self_pid && is_self_process_socket(SocketTransport::Tcp, tuple.src) {
            tracing::debug!(
                src = %tuple.src,
                dst = %tuple.dst,
                "Aborted self-originated TCP SYN entering OS TUN to prevent routing loop"
            );
            remote_failed_task.store(true, Ordering::Release);
            wake_task.notify_flow(tuple);
            return;
        }

        // Port 53 (`any:53`) Fake-IP DNS-over-TCP Hijack (RFC 1035 / RFC 7766 2-byte length prefix).
        // Prevents Android/OS virtual VPN DNS (`198.18.0.2:53`) TCP fallback queries from hitting
        // `UNMAPPED-FAKE-IP` when UDP DNS responses are truncated (`TC=1`) or retried over TCP.
        if tuple.dst.port() == 53 && current_router.tun_dns_hijack() {
            remote_connected_task.store(true, Ordering::Release);
            wake_task.notify_flow(tuple);
            serve_tun_tcp_dns_flow(
                Arc::clone(current_router.dns()),
                to_remote_rx,
                from_remote_tx,
                remote_failed_task,
                wake_task,
                tuple,
            )
            .await;
            return;
        }

        let raw_target = TargetAddr::from(tuple.dst);
        let is_unmapped_fake = current_router.dns().is_unmapped_fake_ip(&raw_target);
        let is_fake = current_router.dns().is_fake_ip(tuple.dst.ip());
        let sniffer_cfg = current_router.sniffer();
        let mut prefetched_first_payload: Option<Vec<u8>> = None;
        let mut sniffed_real_ip: Option<(String, SniffedProtocol)> = None;

        let route_target = if is_unmapped_fake {
            match sniff_tcp_initial_payload(
                &mut to_remote_rx,
                &bridge_closed_tx,
                &wake_task,
                tuple,
                Duration::from_millis(250),
                true,
                true,
            )
            .await
            {
                TcpSniffResult::BridgeClosed => return,
                TcpSniffResult::Sniffed {
                    domain, payload, ..
                } => {
                    if !payload.is_empty() {
                        prefetched_first_payload = Some(payload);
                    }
                    let fake_v4 = match tuple.dst.ip() {
                        IpAddr::V4(v4) => Some(v4),
                        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
                    };
                    if let Some(v4) = fake_v4 {
                        let _ = current_router.dns().recover_unmapped_fake_ip(v4, &domain);
                    }
                    if !current_router.dns().is_unmapped_fake_ip(&raw_target) {
                        raw_target.clone()
                    } else {
                        TargetAddr::new_domain(domain, tuple.dst.port())
                            .unwrap_or_else(|_| raw_target.clone())
                    }
                }
                TcpSniffResult::NoDomain { payload } => {
                    if !payload.is_empty() {
                        prefetched_first_payload = Some(payload);
                    }
                    raw_target.clone()
                }
            }
        } else if !is_fake && sniffer_cfg.should_sniff_real_ip_tcp(tuple.dst.ip(), tuple.dst.port())
        {
            let allow_tls = sniffer_cfg.should_sniff_tls_port(tuple.dst.port());
            let allow_http = sniffer_cfg.should_sniff_http_port(tuple.dst.port());
            match sniff_tcp_initial_payload(
                &mut to_remote_rx,
                &bridge_closed_tx,
                &wake_task,
                tuple,
                Duration::from_millis(150),
                allow_tls,
                allow_http,
            )
            .await
            {
                TcpSniffResult::BridgeClosed => return,
                TcpSniffResult::Sniffed {
                    domain,
                    protocol,
                    payload,
                } => {
                    if !payload.is_empty() {
                        prefetched_first_payload = Some(payload);
                    }
                    let target = TargetAddr::new_domain(domain.clone(), tuple.dst.port())
                        .unwrap_or_else(|_| raw_target.clone());
                    sniffed_real_ip = Some((domain, protocol));
                    target
                }
                TcpSniffResult::NoDomain { payload } => {
                    if !payload.is_empty() {
                        prefetched_first_payload = Some(payload);
                    }
                    raw_target.clone()
                }
            }
        } else {
            raw_target.clone()
        };

        let decision = tokio::select! {
            biased;
            _ = bridge_closed_tx.closed() => return,
            _ = dial_timeout_task.notified() => {
                remote_failed_task.store(true, Ordering::Release);
                wake_task.notify_flow(tuple);
                return;
            }
            d = current_router.route_async_with_context(
                Some(tuple.src.ip()),
                Some(tuple.src),
                crate::platform::process::SocketTransport::Tcp,
                &route_target,
            ) => d,
        };

        // For real-IP flows whose domain was sniffed via TLS SNI / HTTP Host:
        // - Always use the sniffed domain for rule matching and connection telemetry.
        // - Override the remote dial destination with the sniffed domain on PROXY outbounds
        //   when `override-destination` is enabled and the domain is not in `skip-domain`
        //   (defeating local poisoned-IP DNS without adding extra DNS lookups on DIRECT),
        //   while guarding pure-IP TLS flows against hijacking Fake-TLS / REALITY / domain-fronting.
        let (dial_target, sniff_override_tracker) = resolve_real_ip_tcp_dial_target(
            &raw_target,
            &decision.target,
            decision.outbound.exit_category(),
            &sniffer_cfg,
            current_router.sniff_override_guard(),
            sniffed_real_ip.as_ref(),
        );

        // Fast-reject TCP :7 (echo / Android `InetAddress.isReachable()` reachability probes)
        // when routed to a remote `PROXY` outbound so we never waste VPS proxy dials or pollute
        // proxy failure diagnostics with synthetic probe traffic.
        if tuple.dst.port() == 7 && decision.outbound.exit_category() == "PROXY" {
            tracing::debug!(
                src = %tuple.src,
                dst = %decision.target,
                outbound = %decision.outbound.name(),
                "[TUN] Fast-rejecting TCP :7 reachability probe before PROXY outbound dial"
            );
            remote_failed_task.store(true, Ordering::Release);
            wake_task.notify_flow(tuple);
            return;
        }

        let conn_guard = hub_clone.register_connection_with_outbound_guard_sniffed(
            "TUN(smoltcp)",
            "tcp",
            Some(tuple.src),
            &decision.target,
            decision.restored_from_fake_ip.map(|ip| ip.to_string()),
            &decision.rule_type,
            &decision.rule_payload,
            decision.chains.clone(),
            decision.outbound.as_ref(),
            sniffed_real_ip.is_some(),
        );
        let conn_entry = Arc::clone(conn_guard.connection());
        let mut sniff_override_guard = sniff_override_tracker.map(|tracker| {
            RealIpTlsOverrideGuard::new(
                Arc::clone(current_router.sniff_override_guard()),
                Arc::clone(&hub_clone),
                Arc::clone(&conn_entry),
                tracker,
            )
        });
        hub_clone.push_log(
            "info",
            format!(
                "[TUN] {} -> {} (raw {}, dial {}) [{}] via {} ({})",
                tuple.src,
                decision.target,
                tuple.dst,
                dial_target,
                decision.rule_type,
                decision.outbound.name(),
                decision.outbound.exit_category()
            ),
        );

        let dial_start = Instant::now();
        let elapsed_mono = flow_created_at.elapsed();
        let elapsed_wall =
            Duration::from_millis(TelemetryHub::now_ms().saturating_sub(flow_created_wall_ms));
        let rem_connect_budget =
            OUTBOUND_CONNECT_TIMEOUT.saturating_sub(elapsed_mono.max(elapsed_wall));
        let make_timeout_err = || {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "outbound dial+handshake to {} via '{}' timed out after {}s",
                    dial_target,
                    decision.outbound.name(),
                    OUTBOUND_CONNECT_TIMEOUT.as_secs()
                ),
            )
        };
        let dial_res = if rem_connect_budget.is_zero() {
            Err(make_timeout_err())
        } else {
            tokio::select! {
                biased;
                _ = conn_entry.closed() => {
                    if let Some(g) = sniff_override_guard.as_mut() {
                        g.disarm();
                    }
                    remote_failed_task.store(true, Ordering::Release);
                    wake_task.notify_flow(tuple);
                    return;
                }
                _ = bridge_closed_tx.closed() => {
                    if let Some(g) = sniff_override_guard.as_mut() {
                        g.disarm();
                    }
                    return;
                }
                _ = dial_timeout_task.notified() => {
                    Err(make_timeout_err())
                }
                res = tokio::time::timeout(
                    rem_connect_budget,
                    decision.outbound.connect_tcp(&dial_target),
                ) => {
                    match res {
                        Ok(inner) => inner,
                        Err(_) => Err(make_timeout_err()),
                    }
                }
            }
        };

        let outbound = match dial_res {
            Ok(s) => s,
            Err(err) => {
                if let Some(g) = sniff_override_guard.as_mut() {
                    g.mark_dial_failed();
                }
                tracing::debug!(
                    "[TUN] outbound connect failed for {} -> {}: {}",
                    tuple.src,
                    decision.target,
                    err
                );
                conn_guard.record_failed(&err.to_string());
                remote_failed_task.store(true, Ordering::Release);
                wake_task.notify_flow(tuple);
                return;
            }
        };
        remote_connected_task.store(true, Ordering::Release);
        wake_task.notify_flow(tuple);
        conn_guard.mark_established();
        if let Some(g) = sniff_override_guard.as_mut() {
            g.mark_established();
        }
        // Defer passive delay stamping until at least 1 downlink byte is received from the
        // remote stream so 0-RTT blackhole proxies (e.g. VLESS/Trojan/SS auth or encryption
        // mismatch that accept TCP with 0 B RX) never receive a misleading healthy latency badge.
        let mut pending_passive_delay = if decision.outbound.exit_category() == "PROXY"
            && !matches!(decision.outbound.name(), "DIRECT" | "REJECT")
        {
            Some((
                current_router,
                decision.outbound,
                dial_start.elapsed().as_millis().max(1) as u64,
            ))
        } else {
            None
        };

        let tracked = conn_guard.into_tracked_stream(outbound);
        let (mut rd, mut wr) = tokio::io::split(tracked);

        let wake_wr = Arc::clone(&wake_task);
        let writer_fut = async move {
            let drain_and_shutdown = async {
                // If an initial payload was prefetched while recovering an unmapped Fake-IP,
                // flush it immediately; otherwise coalesce client-speaks-first payload for up
                // to 15ms for 0-RTT proxy framing before flushing pending proxy headers.
                let mut client_eof = false;
                if let Some(first_chunk) = prefetched_first_payload {
                    if write_payload_batch(&mut wr, first_chunk, &mut to_remote_rx, &wake_wr, tuple)
                        .await
                        .is_err()
                    {
                        return;
                    }
                } else {
                    match tokio::time::timeout(Duration::from_millis(15), to_remote_rx.recv()).await
                    {
                        Ok(Some(first_chunk)) => {
                            if write_payload_batch(
                                &mut wr,
                                first_chunk,
                                &mut to_remote_rx,
                                &wake_wr,
                                tuple,
                            )
                            .await
                            .is_err()
                            {
                                return;
                            }
                        }
                        Ok(None) => {
                            client_eof = true;
                            if wr.flush().await.is_err() {
                                return;
                            }
                        }
                        Err(_) => {
                            if wr.flush().await.is_err() {
                                return;
                            }
                        }
                    }
                }
                if !client_eof {
                    while let Some(first_chunk) = to_remote_rx.recv().await {
                        if write_payload_batch(
                            &mut wr,
                            first_chunk,
                            &mut to_remote_rx,
                            &wake_wr,
                            tuple,
                        )
                        .await
                        .is_err()
                        {
                            return;
                        }
                    }
                }
                let _ = tokio::time::timeout(Duration::from_secs(2), wr.shutdown()).await;
            };
            tokio::select! {
                () = drain_and_shutdown => {}
                () = async {
                    bridge_closed_tx.closed().await;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                } => {}
            }
        };

        let wake_rd = Arc::clone(&wake_task);
        let mut raw_ip_progress = sniff_override_guard
            .as_ref()
            .and_then(|g| g.raw_ip_progress_handle());
        let reader_fut = async move {
            loop {
                let chunk = tokio::select! {
                    biased;
                    _ = from_remote_tx.closed() => break,
                    res = read_downlink_chunk(&mut rd) => match res {
                        Ok(chunk) if chunk.is_empty() => break,
                        Ok(chunk) => chunk,
                        Err(_) => break,
                    },
                };
                if let Some((router, outbound, connect_elapsed_ms)) = pending_passive_delay.take() {
                    router.record_passive_delay_if_stale(
                        outbound.name(),
                        connect_elapsed_ms,
                        180_000,
                    );
                }
                if let Some(handle) = raw_ip_progress.as_mut() {
                    handle.note_download_received();
                }
                if from_remote_tx.send(chunk).await.is_err() {
                    break;
                }
                wake_rd.notify_flow(tuple);
            }
            drop(from_remote_tx);
            wake_rd.notify_flow(tuple);
        };

        tokio::select! {
            _ = async { tokio::join!(writer_fut, reader_fut) } => {}
            _ = conn_entry.closed() => {
                if let Some(g) = sniff_override_guard.as_mut() {
                    g.mark_externally_cancelled();
                }
                remote_failed_task.store(true, Ordering::Release);
                wake_task.notify_flow(tuple);
            }
        }
        if let Some(g) = sniff_override_guard.as_mut() {
            g.finish();
        }
    });

    stack.insert_flow(
        tuple,
        BridgeFlow {
            handle,
            established: false,
            remote_connected,
            dial_timeout_notify,
            dial_timeout_notified_at: None,
            created_at: now,
            created_wall_ms: now_wall,
            last_active: now,
            last_active_wall_ms: now_wall,
            fin_started_at: None,
            fin_started_wall_ms: None,
            pending_tx: BytesMut::new(),
            from_remote_rx,
            to_remote_tx: Some(to_remote_tx),
            _bridge_closed_rx: bridge_closed_rx,
            remote_eof: false,
            remote_failed,
            task_abort: flow_task.abort_handle(),
        },
    );
    Some(handle)
}

enum TcpSniffResult {
    Sniffed {
        domain: String,
        protocol: SniffedProtocol,
        payload: Vec<u8>,
    },
    /// Always returns every byte read from `to_remote_rx` so zero payload bytes are ever lost
    /// when sniffing times out, sees non-TLS/non-HTTP traffic, or hits `MAX_SNIFF_BYTES`.
    NoDomain {
        payload: Vec<u8>,
    },
    BridgeClosed,
}

async fn sniff_tcp_initial_payload(
    to_remote_rx: &mut FlowStreamReceiver,
    bridge_closed_tx: &watch::Sender<()>,
    wake_hub: &FlowWakeHub,
    tuple: FourTuple,
    timeout: Duration,
    allow_tls: bool,
    allow_http: bool,
) -> TcpSniffResult {
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        let chunk_res = tokio::select! {
            biased;
            _ = bridge_closed_tx.closed() => return TcpSniffResult::BridgeClosed,
            _ = tokio::time::sleep_until(deadline) => return TcpSniffResult::NoDomain { payload: buf },
            recv = to_remote_rx.recv() => recv,
        };
        let Some(chunk) = chunk_res else {
            return TcpSniffResult::NoDomain { payload: buf };
        };
        buf.extend_from_slice(&chunk);
        drop(chunk);
        wake_hub.notify_flow(tuple);
        let sniff_window = &buf[..buf.len().min(MAX_SNIFF_BYTES)];
        match sniff_tcp_protocol(sniff_window, allow_tls, allow_http) {
            SniffOutcomeWithProto::Domain { domain, protocol } => {
                return TcpSniffResult::Sniffed {
                    domain,
                    protocol,
                    payload: buf,
                };
            }
            SniffOutcomeWithProto::NoHostname => {
                return TcpSniffResult::NoDomain { payload: buf };
            }
            SniffOutcomeWithProto::NeedMoreBytes => {
                if buf.len() >= MAX_SNIFF_BYTES {
                    return TcpSniffResult::NoDomain { payload: buf };
                }
            }
        }
    }
}

async fn write_payload_batch<W: AsyncWriteExt + Unpin, B: AsRef<[u8]>>(
    wr: &mut W,
    first_chunk: B,
    to_remote_rx: &mut FlowStreamReceiver,
    wake_hub: &FlowWakeHub,
    tuple: FourTuple,
) -> io::Result<()> {
    let first_res = wr.write_all(first_chunk.as_ref()).await;
    drop(first_chunk);
    first_res?;
    wake_hub.notify_flow(tuple);
    while let Ok(more) = to_remote_rx.try_recv() {
        let more_res = wr.write_all(&more).await;
        drop(more);
        more_res?;
        wake_hub.notify_flow(tuple);
    }
    wr.flush().await
}

async fn serve_tun_tcp_dns_flow(
    dns: Arc<crate::dns::fake_ip::FakeIpDnsEngine>,
    mut to_remote_rx: FlowStreamReceiver,
    from_remote_tx: FlowStreamSender,
    remote_failed: Arc<AtomicBool>,
    wake_hub: Arc<FlowWakeHub>,
    tuple: FourTuple,
) {
    const MAX_TUN_TCP_DNS_BUF: usize = 64 * 1024;
    const MAX_TUN_TCP_DNS_MSG: usize = 16 * 1024;
    const TUN_TCP_DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

    let mut rx_buf = BytesMut::with_capacity(512);
    let mut handled_queries = 0usize;

    'conn: loop {
        while rx_buf.len() >= 2 {
            let msg_len = u16::from_be_bytes([rx_buf[0], rx_buf[1]]) as usize;
            if !(12..=MAX_TUN_TCP_DNS_MSG).contains(&msg_len) {
                remote_failed.store(true, Ordering::Release);
                break 'conn;
            }
            if rx_buf.len() < 2 + msg_len {
                break;
            }
            let _ = rx_buf.split_to(2);
            let query = rx_buf.split_to(msg_len);
            let Ok(resp) = dns.handle_dns_packet(&query).await else {
                break 'conn;
            };
            if resp.len() > u16::MAX as usize {
                break 'conn;
            }
            let mut framed = Vec::with_capacity(2 + resp.len());
            framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
            framed.extend_from_slice(&resp);
            if from_remote_tx.send(framed).await.is_err() {
                break 'conn;
            }
            wake_hub.notify_flow(tuple);
            handled_queries += 1;
            if handled_queries >= 64 {
                break 'conn;
            }
        }

        match tokio::time::timeout(TUN_TCP_DNS_IDLE_TIMEOUT, to_remote_rx.recv()).await {
            Ok(Some(chunk)) => {
                if rx_buf.len() + chunk.len() > MAX_TUN_TCP_DNS_BUF {
                    remote_failed.store(true, Ordering::Release);
                    break;
                }
                rx_buf.extend_from_slice(&chunk);
                drop(chunk);
                wake_hub.notify_flow(tuple);
            }
            Ok(None) | Err(_) => break,
        }
    }

    drop(from_remote_tx);
    wake_hub.notify_flow(tuple);
}

fn build_ip_udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            build_ipv4_udp_packet(s4, src.port(), d4, dst.port(), payload)
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            build_ipv6_udp_packet(s6, src.port(), d6, dst.port(), payload)
        }
        _ => None,
    }
}

/// Construct a checksummed IPv4 + UDP packet (used by TUN DNS hijack, general UDP NAT, & packet tests).
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let checksum_caps = ChecksumCapabilities::default();
    let src_v4: Ipv4Address = src_ip;
    let dst_v4: Ipv4Address = dst_ip;
    let udp_repr = UdpRepr { src_port, dst_port };
    let udp_len = udp_repr.header_len() + payload.len();
    let ip_repr = Ipv4Repr {
        src_addr: src_v4,
        dst_addr: dst_v4,
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let total_len = ip_repr.buffer_len() + udp_len;
    if total_len > 65535 {
        return None;
    }
    let mut bytes = vec![0u8; total_len];
    let mut ip_pkt = Ipv4Packet::new_unchecked(&mut bytes);
    ip_repr.emit(&mut ip_pkt, &checksum_caps);
    let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
    udp_repr.emit(
        &mut udp_pkt,
        &IpAddress::Ipv4(src_v4),
        &IpAddress::Ipv4(dst_v4),
        payload.len(),
        |dst| dst.copy_from_slice(payload),
        &checksum_caps,
    );
    Some(bytes)
}

/// Construct a checksummed IPv6 + UDP packet (used by IPv6 TUN DNS hijack, general IPv6 UDP NAT, & tests).
pub fn build_ipv6_udp_packet(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let checksum_caps = ChecksumCapabilities::default();
    let src_v6: Ipv6Address = src_ip;
    let dst_v6: Ipv6Address = dst_ip;
    let udp_repr = UdpRepr { src_port, dst_port };
    let udp_len = udp_repr.header_len() + payload.len();
    if udp_len > 65535 {
        return None;
    }
    let ip_repr = Ipv6Repr {
        src_addr: src_v6,
        dst_addr: dst_v6,
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let total_len = ip_repr.buffer_len() + udp_len;
    let mut bytes = vec![0u8; total_len];
    let mut ip_pkt = Ipv6Packet::new_unchecked(&mut bytes);
    ip_repr.emit(&mut ip_pkt);
    let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
    udp_repr.emit(
        &mut udp_pkt,
        &IpAddress::Ipv6(src_v6),
        &IpAddress::Ipv6(dst_v6),
        payload.len(),
        |dst| dst.copy_from_slice(payload),
        &checksum_caps,
    );
    Some(bytes)
}

/// Construct a checksummed RFC 4443 `ICMPv6 Destination Unreachable (PortUnreachable)` packet
/// quoting an unreachable client IPv6 UDP datagram (`client_v6:client_port -> remote_v6:remote_port`).
fn build_ipv6_udp_port_unreachable_packet(
    client_v6: Ipv6Addr,
    client_port: u16,
    remote_v6: Ipv6Addr,
    remote_port: u16,
    udp_payload: &[u8],
) -> Option<Vec<u8>> {
    let checksum_caps = ChecksumCapabilities::default();
    let orig_udp_pkt =
        build_ipv6_udp_packet(client_v6, client_port, remote_v6, remote_port, udp_payload)?;
    let orig_ip_pkt = Ipv6Packet::new_checked(&orig_udp_pkt).ok()?;
    let orig_ip_repr = Ipv6Repr::parse(&orig_ip_pkt).ok()?;
    let icmp_repr = Icmpv6Repr::DstUnreachable {
        reason: Icmpv6DstUnreachable::PortUnreachable,
        header: orig_ip_repr,
        data: orig_ip_pkt.payload(),
    };
    let icmp_len = icmp_repr.buffer_len();
    let outer_repr = Ipv6Repr {
        src_addr: remote_v6,
        dst_addr: client_v6,
        next_header: IpProtocol::Icmpv6,
        payload_len: icmp_len,
        hop_limit: 64,
    };
    let mut bytes = vec![0u8; outer_repr.buffer_len() + icmp_len];
    let mut outer_pkt = Ipv6Packet::new_unchecked(&mut bytes);
    outer_repr.emit(&mut outer_pkt);
    let mut icmp_pkt = Icmpv6Packet::new_unchecked(outer_pkt.payload_mut());
    icmp_repr.emit(&remote_v6, &client_v6, &mut icmp_pkt, &checksum_caps);
    Some(bytes)
}

/// RAII guard owning an attached cross-platform OS system TUN interface (`Linux /dev/net/tun`,
/// `Windows Wintun`, or `macOS Darwin utun`), its routing/DNS state, `SocketProtector`, and `RecoveryJournal`.
pub struct OsTunGuard {
    session: parking_lot::Mutex<Option<Box<dyn crate::platform::tun::SystemTunSession>>>,
}

impl OsTunGuard {
    pub fn health(&self) -> Option<crate::platform::tun::TunHealthSnapshot> {
        self.session.lock().as_ref().map(|s| s.health())
    }

    pub fn stop_now(&self) {
        if let Some(mut s) = self.session.lock().take() {
            s.stop();
        }
    }

    #[cfg(test)]
    pub(crate) fn from_test_session(
        session: Box<dyn crate::platform::tun::SystemTunSession>,
    ) -> Self {
        Self {
            session: parking_lot::Mutex::new(Some(session)),
        }
    }
}

impl Drop for OsTunGuard {
    fn drop(&mut self) {
        self.stop_now();
    }
}

/// Attach our userspace `VirtualTunHandle` onto a real OS system TUN interface using a full
/// cross-platform `TunLaunchSpec`.
pub fn attach_os_tun_with_spec(
    spec: crate::platform::tun::TunLaunchSpec,
    handle: VirtualTunHandle,
) -> io::Result<OsTunGuard> {
    let session = crate::platform::tun::attach_platform_system_tun(spec, handle)?;
    Ok(OsTunGuard {
        session: parking_lot::Mutex::new(Some(session)),
    })
}

/// Attach our userspace `VirtualTunHandle` onto a real OS system TUN interface with default options.
pub fn attach_os_tun(
    device_name: &str,
    mtu: usize,
    fake_ip_net: Ipv4Net,
    bypass_ips: Vec<IpAddr>,
    handle: VirtualTunHandle,
) -> io::Result<OsTunGuard> {
    let gw_v4 = Ipv4Addr::from(u32::from(fake_ip_net.network()).saturating_add(1));
    let tun_ipv4_cidr = Ipv4Net::new(gw_v4, fake_ip_net.prefix_len()).unwrap_or(fake_ip_net);
    let tun_ipv6_cidr = crate::platform::tun::DEFAULT_TUN_IPV6_CIDR
        .parse()
        .expect("valid default TUN IPv6 CIDR");

    let spec = crate::platform::tun::TunLaunchSpec {
        device_name: device_name.to_string(),
        mtu,
        auto_route: true,
        strict_route: false,
        enable_ipv6: false,
        auto_detect_interface: true,
        dns_hijack: true,
        fake_ip_net,
        tun_ipv4_cidr,
        tun_ipv6_cidr,
        bypass_ips,
        dns_bypass_ips: Vec::new(),
        route_exclude_cidrs: Vec::new(),
        local_dns_addr: None,
        wintun_dll_path: None,
        state_dir: crate::platform::recovery::default_state_dir(),
        dns_engine: None,
        network_change_hook: None,
    };
    attach_os_tun_with_spec(spec, handle)
}

/// Backward-compatible wrapper calling `attach_os_tun` with default Fake-IP range (`198.18.0.0/15`).
pub fn try_attach_linux_os_tun(
    device_name: &str,
    handle: VirtualTunHandle,
) -> io::Result<OsTunGuard> {
    let default_net: Ipv4Net = "198.18.0.0/15".parse().expect("valid CIDR");
    attach_os_tun(device_name, 1500, default_net, Vec::new(), handle)
}

#[cfg(test)]
#[path = "tun_tests.rs"]
mod tests;

#[cfg(test)]
mod passive_delay_tests {
    use super::*;
    use async_trait::async_trait;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct SimulatedProxyOutbound {
        name: &'static str,
        connect_delay: Duration,
        reply_payload: Option<&'static [u8]>,
        keep_open_after_reply: bool,
    }

    #[async_trait]
    impl crate::outbound::OutboundHandler for SimulatedProxyOutbound {
        fn name(&self) -> &str {
            self.name
        }

        fn protocol(&self) -> &'static str {
            "VLESS"
        }

        fn exit_category(&self) -> &'static str {
            "PROXY"
        }

        async fn connect_tcp(
            &self,
            _target: &TargetAddr,
        ) -> io::Result<crate::outbound::BoxedStream> {
            tokio::time::sleep(self.connect_delay).await;
            let (client_side, mut server_side) = tokio::io::duplex(4096);
            let reply_payload = self.reply_payload;
            let keep_open = self.keep_open_after_reply;
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                let _ =
                    tokio::time::timeout(Duration::from_secs(2), server_side.read(&mut buf)).await;
                if let Some(bytes) = reply_payload {
                    let _ = server_side.write_all(bytes).await;
                    let _ = server_side.flush().await;
                    if keep_open {
                        // Simulate a long-lived stream (e.g. HTTP/2 or push channel) that stays
                        // open after sending its initial response bytes.
                        let _ = server_side.read(&mut buf).await;
                    }
                }
                let _ = server_side.shutdown().await;
            });
            Ok(Box::new(client_side))
        }
    }

    fn build_ipv4_tcp_pkt(
        src: (Ipv4Addr, u16),
        dst: (Ipv4Addr, u16),
        control: smoltcp::wire::TcpControl,
        seq: i32,
        ack: Option<i32>,
        payload: &[u8],
    ) -> Vec<u8> {
        let checksum_caps = ChecksumCapabilities::default();
        let (src_ip, src_port) = src;
        let (dst_ip, dst_port) = dst;
        let is_syn = control == smoltcp::wire::TcpControl::Syn;
        let tcp_repr = smoltcp::wire::TcpRepr {
            src_port,
            dst_port,
            control,
            seq_number: smoltcp::wire::TcpSeqNumber(seq),
            ack_number: ack.map(smoltcp::wire::TcpSeqNumber),
            window_len: 65535,
            window_scale: None,
            max_seg_size: is_syn.then_some(1440),
            sack_permitted: is_syn,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let tcp_len = tcp_repr.buffer_len();
        let ip_repr = Ipv4Repr {
            src_addr: src_ip,
            dst_addr: dst_ip,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_len,
            hop_limit: 64,
        };
        let mut bytes = vec![0u8; ip_repr.buffer_len() + tcp_len];
        let mut ip_pkt = Ipv4Packet::new_unchecked(&mut bytes);
        ip_repr.emit(&mut ip_pkt, &checksum_caps);
        let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
        tcp_repr.emit(
            &mut tcp_pkt,
            &IpAddress::Ipv4(src_ip),
            &IpAddress::Ipv4(dst_ip),
            &checksum_caps,
        );
        bytes
    }

    async fn run_tun_tcp_exchange(
        vtun: &mut VirtualTunHandle,
        client: (Ipv4Addr, u16),
        dst: (Ipv4Addr, u16),
        payload: &[u8],
        expect_downlink: bool,
    ) {
        vtun.ingress_tx
            .send(build_ipv4_tcp_pkt(
                client,
                dst,
                smoltcp::wire::TcpControl::Syn,
                1_000,
                None,
                &[],
            ))
            .await
            .unwrap();

        let server_next_seq = {
            let syn_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                let rem = syn_deadline.saturating_duration_since(tokio::time::Instant::now());
                let raw = tokio::time::timeout(rem, vtun.egress_rx.recv())
                    .await
                    .expect("expected SYN-ACK")
                    .expect("egress channel open");
                if let Ok(ip4_sa) = Ipv4Packet::new_checked(&raw)
                    && let Ok(tcp_sa) = TcpPacket::new_checked(ip4_sa.payload())
                    && tcp_sa.dst_port() == client.1
                    && tcp_sa.src_port() == dst.1
                {
                    assert!(tcp_sa.syn() && tcp_sa.ack());
                    break tcp_sa.seq_number().0.wrapping_add(1);
                }
            }
        };

        vtun.ingress_tx
            .send(build_ipv4_tcp_pkt(
                client,
                dst,
                smoltcp::wire::TcpControl::None,
                1_001,
                Some(server_next_seq),
                &[],
            ))
            .await
            .unwrap();

        vtun.ingress_tx
            .send(build_ipv4_tcp_pkt(
                client,
                dst,
                smoltcp::wire::TcpControl::Psh,
                1_001,
                Some(server_next_seq),
                payload,
            ))
            .await
            .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut saw_payload = false;
        let mut saw_fin = false;
        while tokio::time::Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(rem, vtun.egress_rx.recv()).await {
                Ok(Some(raw)) => {
                    if let Ok(ip4) = Ipv4Packet::new_checked(&raw)
                        && let Ok(tcp) = TcpPacket::new_checked(ip4.payload())
                        && tcp.dst_port() == client.1
                        && tcp.src_port() == dst.1
                    {
                        if !tcp.payload().is_empty() {
                            saw_payload = true;
                            if expect_downlink {
                                break;
                            }
                        }
                        if tcp.fin() || tcp.rst() {
                            saw_fin = true;
                            if !expect_downlink {
                                // ACK remote FIN and send client FIN to close flow cleanly.
                                let ack_seq = tcp.seq_number().0.wrapping_add(1);
                                let _ = vtun
                                    .ingress_tx
                                    .send(build_ipv4_tcp_pkt(
                                        client,
                                        dst,
                                        smoltcp::wire::TcpControl::Fin,
                                        1_001i32.wrapping_add(payload.len() as i32),
                                        Some(ack_seq),
                                        &[],
                                    ))
                                    .await;
                                break;
                            }
                        }
                    }
                }
                _ => break,
            }
        }
        if expect_downlink {
            assert!(
                saw_payload,
                "expected >= 1 downlink byte from healthy proxy"
            );
        } else {
            assert!(!saw_payload, "blackhole proxy must emit 0 downlink bytes");
            assert!(saw_fin, "expected FIN/RST from blackhole proxy EOF");
        }
    }

    #[tokio::test]
    async fn tun_passive_delay_not_recorded_on_zero_rx_blackhole_and_recorded_on_first_rx_byte() {
        let dns = Arc::new(
            crate::dns::FakeIpDnsEngine::new(&crate::config::DnsConfig::default()).unwrap(),
        );
        let blackhole_ip = dns.assign_fake_ip("blackhole.example.test");
        let healthy_ip = dns.assign_fake_ip("healthy.example.test");

        let mut outbounds: HashMap<String, crate::outbound::DynOutbound> = HashMap::new();
        outbounds.insert(
            "blackhole-vless".to_string(),
            Arc::new(SimulatedProxyOutbound {
                name: "blackhole-vless",
                connect_delay: Duration::from_millis(20),
                reply_payload: None,
                keep_open_after_reply: false,
            }),
        );
        outbounds.insert(
            "healthy-vless".to_string(),
            Arc::new(SimulatedProxyOutbound {
                name: "healthy-vless",
                connect_delay: Duration::from_millis(20),
                reply_payload: Some(b"OK"),
                keep_open_after_reply: true,
            }),
        );

        let rules = vec![
            "DOMAIN,blackhole.example.test,blackhole-vless".to_string(),
            "DOMAIN,healthy.example.test,healthy-vless".to_string(),
            "MATCH,DIRECT".to_string(),
        ];
        let router = Arc::new(
            Router::new(crate::config::RunMode::Rule, outbounds, &[], &rules, dns).unwrap(),
        );
        let router_slot = Arc::new(RwLock::new(Arc::clone(&router)));
        let hub = Arc::new(TelemetryHub::new());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (mut vtun, tun_task) =
            spawn_userspace_tun(1500, router_slot, Arc::clone(&hub), shutdown_rx);

        // 1. Blackhole proxy completes TCP connect (~20ms) then immediately EOFs with 0 B RX:
        //    must NEVER stamp passive delay on `router.delays()`.
        run_tun_tcp_exchange(
            &mut vtun,
            (Ipv4Addr::new(198, 18, 0, 10), 55001),
            (blackhole_ip, 443),
            b"client-hello-to-blackhole",
            false,
        )
        .await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while hub.zero_rx_closed_total() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("blackhole flow should close as zeroRx");
        assert_eq!(
            router.delays().latest_delay("blackhole-vless"),
            None,
            "0-RX blackhole proxy must NOT receive a fake passive delay badge"
        );

        // 2. Healthy proxy sends >= 1 downlink byte and stays open (long-lived stream):
        //    must promptly stamp passive delay (~20ms) as soon as the first byte arrives!
        run_tun_tcp_exchange(
            &mut vtun,
            (Ipv4Addr::new(198, 18, 0, 10), 55002),
            (healthy_ip, 443),
            b"client-hello-to-healthy",
            true,
        )
        .await;
        let recorded = router
            .delays()
            .latest_delay("healthy-vless")
            .expect("healthy proxy must record passive delay upon first downlink byte");
        assert!(
            recorded >= 10,
            "expected recorded connect elapsed >= 10ms, got {recorded}ms"
        );

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(1), tun_task).await;
    }
}
