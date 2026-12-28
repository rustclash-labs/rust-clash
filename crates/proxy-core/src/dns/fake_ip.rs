use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::{BufMut, BytesMut};
use dashmap::{DashMap, mapref::entry::Entry};
use ipnet::Ipv4Net;
use lru::LruCache;
use parking_lot::Mutex;
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Notify, Semaphore, watch},
    task::JoinHandle,
};

use crate::{
    addr::{HostName, TargetAddr},
    config::DnsConfig,
    dns::{
        upstream::{BootstrapDnsServer, DnsEndpointHost, DnsUpstream, clear_dns_upstream_pools},
        wire::{
            DnsAnswerData, DnsQueryPacket, QTYPE_A, QTYPE_AAAA, QTYPE_HTTPS, QTYPE_PTR, QTYPE_SVCB,
            build_dns_query, extract_dns_response_meta, extract_ip_answers,
            patch_cached_dns_wire_response,
        },
    },
    error::{ProxyError, Result},
};

const MIN_POSITIVE_TTL_SECS: u64 = 5;
const MAX_POSITIVE_TTL_SECS: u64 = 3600;
const MIN_NEGATIVE_TTL_SECS: u64 = 5;
const MAX_NEGATIVE_TTL_SECS: u64 = 60;
const MIN_NXDOMAIN_TTL_SECS: u64 = 60;
const DEFAULT_NXDOMAIN_TTL_SECS: u64 = 180;
const MAX_NXDOMAIN_TTL_SECS: u64 = 600;
const SERVFAIL_NEGATIVE_TTL_SECS: u64 = 2;
const STALE_IF_ERROR_MAX_AGE_SECS: u64 = 1800;
const STALE_IF_ERROR_GRACE_TTL_SECS: u64 = 15;
const FAKE_IP_TRANSIENT_FAILURE_PACE_MS: u64 = 80;
/// RFC 8305 Happy Eyeballs v2 resolution delay: once one address family (`A` or `AAAA`) returns a
/// usable IP, wait at most this long for the slower family so a stalled/timed-out `AAAA` query on
/// mobile cellular never blocks a ready IPv4 dial for 3s-7.5s.
const DUAL_STACK_DNS_RESOLUTION_DELAY: Duration = Duration::from_millis(150);
const MAX_CONCURRENT_DNS_UDP_TASKS: usize = 256;
const MAX_CONCURRENT_DNS_TCP_CONNS: usize = 128;
const MAX_PERSISTED_FAKE_IP_ENTRIES: usize = 2048;
const MAX_FAKE_IP_PERSIST_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;

async fn join_dual_stack_resolution<FA, F6, RA, R6>(
    fut_a: FA,
    fut_aaaa: F6,
    a_has_usable: impl Fn(&RA) -> bool,
    aaaa_has_usable: impl Fn(&R6) -> bool,
    fallback_a: impl FnOnce() -> RA,
    fallback_aaaa: impl FnOnce() -> R6,
) -> (RA, R6)
where
    FA: std::future::Future<Output = RA>,
    F6: std::future::Future<Output = R6>,
{
    tokio::pin!(fut_a);
    tokio::pin!(fut_aaaa);
    tokio::select! {
        res_a = &mut fut_a => {
            let res_aaaa = if a_has_usable(&res_a) {
                tokio::time::timeout(DUAL_STACK_DNS_RESOLUTION_DELAY, fut_aaaa)
                    .await
                    .unwrap_or_else(|_| fallback_aaaa())
            } else {
                fut_aaaa.await
            };
            (res_a, res_aaaa)
        }
        res_aaaa = &mut fut_aaaa => {
            let res_a = if aaaa_has_usable(&res_aaaa) {
                tokio::time::timeout(DUAL_STACK_DNS_RESOLUTION_DELAY, fut_a)
                    .await
                    .unwrap_or_else(|_| fallback_a())
            } else {
                fut_a.await
            };
            (res_a, res_aaaa)
        }
    }
}

fn compute_negative_ttl_secs(min_neg_ttl: Option<u64>, nxdomain: bool) -> u64 {
    if nxdomain {
        min_neg_ttl
            .unwrap_or(DEFAULT_NXDOMAIN_TTL_SECS)
            .clamp(MIN_NXDOMAIN_TTL_SECS, MAX_NXDOMAIN_TTL_SECS)
    } else {
        min_neg_ttl
            .unwrap_or(5)
            .clamp(MIN_NEGATIVE_TTL_SECS, MAX_NEGATIVE_TTL_SECS)
    }
}

#[derive(Clone, Debug)]
enum InflightOutcome {
    Pending,
    Resolved(std::result::Result<Vec<IpAddr>, String>),
    Cancelled,
}

type InflightKey = (u64, String, bool);
type InflightMap = DashMap<InflightKey, watch::Sender<InflightOutcome>>;

struct InflightLookupGuard<'a> {
    map: &'a InflightMap,
    key: InflightKey,
    tx: watch::Sender<InflightOutcome>,
    completed: bool,
}

impl<'a> InflightLookupGuard<'a> {
    fn acquire(
        map: &'a InflightMap,
        key: InflightKey,
    ) -> std::result::Result<Self, watch::Receiver<InflightOutcome>> {
        match map.entry(key.clone()) {
            Entry::Occupied(occ) => Err(occ.get().subscribe()),
            Entry::Vacant(vac) => {
                let (tx, _rx) = watch::channel(InflightOutcome::Pending);
                vac.insert(tx.clone());
                Ok(Self {
                    map,
                    key,
                    tx,
                    completed: false,
                })
            }
        }
    }

    fn finish(mut self, res: &Result<Vec<IpAddr>>) {
        self.completed = true;
        self.map.remove(&self.key);
        let outcome = match res {
            Ok(ips) => InflightOutcome::Resolved(Ok(ips.clone())),
            Err(ProxyError::Dns(msg)) => InflightOutcome::Resolved(Err(msg.clone())),
            Err(err) => InflightOutcome::Resolved(Err(err.to_string())),
        };
        let _ = self.tx.send(outcome);
    }
}

impl Drop for InflightLookupGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.map.remove(&self.key);
            let _ = self.tx.send(InflightOutcome::Cancelled);
        }
    }
}

async fn wait_for_inflight_outcome(
    rx: &mut watch::Receiver<InflightOutcome>,
) -> Option<Result<Vec<IpAddr>>> {
    let wait_res = tokio::time::timeout(
        Duration::from_secs(10),
        rx.wait_for(|state| !matches!(state, InflightOutcome::Pending)),
    )
    .await;
    let Ok(Ok(state_ref)) = wait_res else {
        return None;
    };
    match &*state_ref {
        InflightOutcome::Resolved(Ok(ips)) => Some(Ok(ips.clone())),
        InflightOutcome::Resolved(Err(msg)) => Some(Err(ProxyError::Dns(msg.clone()))),
        InflightOutcome::Pending | InflightOutcome::Cancelled => None,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FakeIpEntry {
    pub ip: String,
    pub domain: String,
}

#[derive(Serialize, Deserialize)]
struct PersistedFakeIpState {
    version: u32,
    fake_ip_range: String,
    saved_at_epoch_ms: u64,
    entries: Vec<FakeIpEntry>,
}

fn current_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct DnsTelemetrySnapshot {
    pub total_queries: u64,
    pub fake_ip_hits: u64,
    pub cache_hits: u64,
    #[serde(default)]
    pub resolver_cache_hits: u64,
    #[serde(default)]
    pub suppressed_queries: u64,
    #[serde(default)]
    pub nxdomain_hits: u64,
    pub upstream_queries: u64,
    pub upstream_errors: u64,
    pub upstream_avg_ms: u64,
    pub upstream_max_ms: u64,
    pub active_fake_ip_entries: usize,
}

#[derive(Clone, Debug, Default)]
pub struct PositiveDnsCacheSeed {
    pub(crate) proxy_entries: Vec<(String, Instant, u64, Vec<IpAddr>)>,
    pub(crate) bootstrap_entries: Vec<(String, Instant, u64, Vec<IpAddr>)>,
}

impl PositiveDnsCacheSeed {
    pub fn is_empty(&self) -> bool {
        self.proxy_entries.is_empty() && self.bootstrap_entries.is_empty()
    }
}

#[derive(Clone, Debug)]
enum CachedIpResolution {
    Positive {
        expires_at: Instant,
        expires_wall_ms: u64,
        stale_until: Instant,
        stale_until_wall_ms: u64,
        ips: Vec<IpAddr>,
    },
    Negative {
        expires_at: Instant,
        expires_wall_ms: u64,
        nxdomain: bool,
    },
    TransientFailure {
        expires_at: Instant,
        expires_wall_ms: u64,
    },
}

impl CachedIpResolution {
    fn new_positive(ttl_secs: u64, ips: Vec<IpAddr>) -> Self {
        let now_mono = Instant::now();
        let now_wall = current_epoch_ms();
        let expires_at = now_mono + Duration::from_secs(ttl_secs);
        let expires_wall_ms = now_wall.saturating_add(ttl_secs.saturating_mul(1_000));
        let stale_until = expires_at + Duration::from_secs(STALE_IF_ERROR_MAX_AGE_SECS);
        let stale_until_wall_ms =
            expires_wall_ms.saturating_add(STALE_IF_ERROR_MAX_AGE_SECS * 1_000);
        Self::Positive {
            expires_at,
            expires_wall_ms,
            stale_until,
            stale_until_wall_ms,
            ips,
        }
    }

    fn new_negative(ttl_secs: u64, nxdomain: bool) -> Self {
        let now_mono = Instant::now();
        let now_wall = current_epoch_ms();
        Self::Negative {
            expires_at: now_mono + Duration::from_secs(ttl_secs),
            expires_wall_ms: now_wall.saturating_add(ttl_secs.saturating_mul(1_000)),
            nxdomain,
        }
    }

    fn new_transient_failure() -> Self {
        let now_mono = Instant::now();
        let now_wall = current_epoch_ms();
        Self::TransientFailure {
            expires_at: now_mono + Duration::from_secs(SERVFAIL_NEGATIVE_TTL_SECS),
            expires_wall_ms: now_wall.saturating_add(SERVFAIL_NEGATIVE_TTL_SECS * 1_000),
        }
    }
}

#[derive(Clone, Debug)]
struct CachedWirePacket {
    inserted_at: Instant,
    inserted_wall_ms: u64,
    expires_at: Instant,
    expires_wall_ms: u64,
    wire: Vec<u8>,
}

impl CachedWirePacket {
    fn new(ttl_secs: u64, wire: Vec<u8>) -> Self {
        let now_mono = Instant::now();
        let now_wall = current_epoch_ms();
        Self {
            inserted_at: now_mono,
            inserted_wall_ms: now_wall,
            expires_at: now_mono + Duration::from_secs(ttl_secs),
            expires_wall_ms: now_wall.saturating_add(ttl_secs.saturating_mul(1_000)),
            wire,
        }
    }
}

struct PoolInner {
    ip_to_domain: LruCache<Ipv4Addr, String>,
    domain_to_ip: HashMap<String, Ipv4Addr>,
    cursor: u32,
    start_host: u32,
    end_host: u32,
}

impl PoolInner {
    fn new(net: Ipv4Net, capacity: usize) -> Self {
        let net_u32 = u32::from(net.network());
        let bcast_u32 = u32::from(net.broadcast());
        // Skip .0 (network) and .1 (local TUN adapter IP); reserve (bcast - 1) for TUN peer DNS IP
        let start_host = (net_u32.saturating_add(2)).min(bcast_u32);
        let end_host = bcast_u32.saturating_sub(2).max(start_host);
        Self {
            ip_to_domain: LruCache::new(
                NonZeroUsize::new(capacity.max(64)).expect("non-zero capacity"),
            ),
            domain_to_ip: HashMap::with_capacity(capacity.min(4096)),
            cursor: start_host,
            start_host,
            end_host,
        }
    }

    fn get_or_assign(&mut self, domain: &str) -> (Ipv4Addr, bool) {
        let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(&existing_ip) = self.domain_to_ip.get(&normalized) {
            if self.ip_to_domain.get(&existing_ip) == Some(&normalized) {
                return (existing_ip, false);
            }
            self.domain_to_ip.remove(&normalized);
        }

        let total_span = (self.end_host - self.start_host) as usize + 1;
        let mut chosen = None;
        if self.ip_to_domain.len() < total_span {
            for _ in 0..total_span {
                let candidate = Ipv4Addr::from(self.cursor);
                self.cursor = if self.cursor >= self.end_host {
                    self.start_host
                } else {
                    self.cursor + 1
                };
                if !self.ip_to_domain.contains(&candidate) {
                    chosen = Some(candidate);
                    break;
                }
            }
        }

        let ip = match chosen {
            Some(ip) => ip,
            None => {
                if let Some((evicted_ip, evicted_domain)) = self.ip_to_domain.pop_lru() {
                    if self.domain_to_ip.get(&evicted_domain) == Some(&evicted_ip) {
                        self.domain_to_ip.remove(&evicted_domain);
                    }
                    evicted_ip
                } else {
                    let fallback = Ipv4Addr::from(self.cursor);
                    self.cursor = if self.cursor >= self.end_host {
                        self.start_host
                    } else {
                        self.cursor + 1
                    };
                    fallback
                }
            }
        };

        if let Some((evicted_ip, evicted_domain)) = self.ip_to_domain.push(ip, normalized.clone())
            && evicted_domain != normalized
            && self.domain_to_ip.get(&evicted_domain) == Some(&evicted_ip)
        {
            self.domain_to_ip.remove(&evicted_domain);
        }
        self.domain_to_ip.insert(normalized, ip);
        (ip, true)
    }

    fn insert_preserved(&mut self, ip: Ipv4Addr, domain: &str, net: Ipv4Net) -> bool {
        let ip_u32 = u32::from(ip);
        if !net.contains(&ip) || ip_u32 < self.start_host || ip_u32 > self.end_host {
            return false;
        }
        let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            return false;
        }
        if let Some(prev_ip) = self.domain_to_ip.remove(&normalized)
            && prev_ip != ip
        {
            self.ip_to_domain.pop(&prev_ip);
        }
        if let Some((evicted_ip, evicted_domain)) = self.ip_to_domain.push(ip, normalized.clone())
            && evicted_domain != normalized
            && self.domain_to_ip.get(&evicted_domain) == Some(&evicted_ip)
        {
            self.domain_to_ip.remove(&evicted_domain);
        }
        self.domain_to_ip.insert(normalized, ip);
        if ip_u32 >= self.cursor {
            self.cursor = if ip_u32 >= self.end_host {
                self.start_host
            } else {
                ip_u32 + 1
            };
        }
        true
    }

    fn recover_unmapped(&mut self, ip: Ipv4Addr, domain: &str, net: Ipv4Net) -> bool {
        let ip_u32 = u32::from(ip);
        if !net.contains(&ip) || ip_u32 < self.start_host || ip_u32 > self.end_host {
            return false;
        }
        if self.ip_to_domain.contains(&ip) {
            return false;
        }
        let Some(normalized) = crate::inbound::sniff::normalize_valid_hostname(domain) else {
            return false;
        };
        if let Some((evicted_ip, evicted_domain)) = self.ip_to_domain.push(ip, normalized.clone())
            && self.domain_to_ip.get(&evicted_domain) == Some(&evicted_ip)
        {
            self.domain_to_ip.remove(&evicted_domain);
        }
        self.domain_to_ip.entry(normalized).or_insert(ip);
        true
    }

    fn lookup_domain(&mut self, ip: Ipv4Addr) -> Option<String> {
        self.ip_to_domain.get(&ip).cloned()
    }

    fn lookup_ip(&mut self, domain: &str) -> Option<Ipv4Addr> {
        let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let ip = *self.domain_to_ip.get(&normalized)?;
        if self.ip_to_domain.get(&ip) == Some(&normalized) {
            Some(ip)
        } else {
            self.domain_to_ip.remove(&normalized);
            None
        }
    }

    fn snapshot(&self) -> Vec<FakeIpEntry> {
        self.ip_to_domain
            .iter()
            .map(|(ip, domain)| FakeIpEntry {
                ip: ip.to_string(),
                domain: domain.clone(),
            })
            .collect()
    }
}

#[derive(Clone, Debug)]
struct CompiledHostsRule {
    pattern: String,
    ips: Vec<IpAddr>,
}

#[derive(Clone, Debug)]
struct CompiledPolicyRule {
    pattern: String,
    upstreams: Vec<DnsUpstream>,
}

fn label_glob_matches(text: &str, pat: &str) -> bool {
    if pat == "*" {
        return !text.is_empty();
    }
    if !pat.contains('*') {
        return text == pat;
    }
    let tb = text.as_bytes();
    let pb = pat.as_bytes();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut match_ti = 0usize;

    while ti < tb.len() {
        if pi < pb.len() && pb[pi] == tb[ti] {
            ti += 1;
            pi += 1;
        } else if pi < pb.len() && pb[pi] == b'*' {
            star_pi = Some(pi);
            match_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < pb.len() && pb[pi] == b'*' {
        pi += 1;
    }
    pi == pb.len()
}

fn labels_match_glob_slice(domain_labels: &[&str], pat_labels: &[&str]) -> bool {
    if domain_labels.len() != pat_labels.len() {
        return false;
    }
    domain_labels
        .iter()
        .zip(pat_labels.iter())
        .all(|(d, p)| label_glob_matches(d, p))
}

/// Split a Clash/Mihomo pattern key (which may be comma-separated, such as
/// `"+.internal.corp,+.edge.corp"` or `"geosite:cn,private"`), preserving the `"geosite:"`
/// prefix for bare subsequent category tokens.
pub(crate) fn split_clash_pattern_list(raw_key: &str) -> Vec<String> {
    let trimmed = raw_key.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if !trimmed.contains(',') {
        return vec![trimmed.to_string()];
    }
    let mut out = Vec::new();
    let mut inherit_geosite = false;
    for (idx, part) in trimmed.split(',').enumerate() {
        let tok = part.trim();
        if tok.is_empty() {
            continue;
        }
        if idx == 0
            && tok.len() > 8
            && tok.is_char_boundary(8)
            && tok[..8].eq_ignore_ascii_case("geosite:")
        {
            inherit_geosite = true;
            out.push(tok.to_string());
        } else if inherit_geosite
            && !tok.contains(':')
            && !tok.contains('.')
            && !tok.contains('*')
            && !tok.contains('+')
        {
            out.push(format!("geosite:{tok}"));
        } else {
            out.push(tok.to_string());
        }
    }
    out
}

/// Match `domain` against a single Clash/Mihomo domain pattern, returning a specificity score
/// (`Exact > Multi-label Wildcard > Suffix (+./.) > GeoSite > Catch-All`) when matched.
pub fn domain_matches_clash_pattern(domain: &str, raw_pat: &str) -> Option<u32> {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() {
        return None;
    }
    let p = raw_pat.trim().trim_end_matches('.').to_ascii_lowercase();
    if p.is_empty() {
        return None;
    }
    if p == "+" || p == "+.*" {
        return Some(100);
    }
    if let Some(rest) = p.strip_prefix("geosite:") {
        let cat = rest.trim();
        if cat.is_empty() {
            return None;
        }
        if let Some(builtin) = crate::router::geosite_data::lookup_builtin_geosite(cat)
            && crate::router::geodata::matches_geosite_dynamic(cat, builtin, &d)
        {
            return Some(1000 + (cat.len().min(128) as u32));
        }
        return None;
    }
    if let Some(suffix) = p.strip_prefix("+.") {
        if suffix.is_empty() {
            return None;
        }
        if !suffix.contains('*') {
            if d == suffix || d.ends_with(&format!(".{suffix}")) {
                let labels = suffix.bytes().filter(|&b| b == b'.').count() as u32 + 1;
                return Some(2000 + labels * 64 + (suffix.len().min(255) as u32));
            }
            return None;
        }
        let d_labels: Vec<&str> = d.split('.').collect();
        let s_labels: Vec<&str> = suffix.split('.').collect();
        if d_labels.len() >= s_labels.len()
            && labels_match_glob_slice(&d_labels[d_labels.len() - s_labels.len()..], &s_labels)
        {
            let lit_labels = s_labels.iter().filter(|&&l| !l.contains('*')).count() as u32;
            return Some(2000 + lit_labels * 64 + (suffix.len().min(255) as u32));
        }
        return None;
    }
    if let Some(suffix) = p.strip_prefix('.') {
        if suffix.is_empty() {
            return None;
        }
        let d_labels: Vec<&str> = d.split('.').collect();
        let s_labels: Vec<&str> = suffix.split('.').collect();
        if d_labels.len() > s_labels.len()
            && labels_match_glob_slice(&d_labels[d_labels.len() - s_labels.len()..], &s_labels)
        {
            let lit_labels = s_labels.iter().filter(|&&l| !l.contains('*')).count() as u32;
            return Some(2000 + lit_labels * 64 + (suffix.len().min(255) as u32));
        }
        return None;
    }
    if p.contains('*') {
        let d_labels: Vec<&str> = d.split('.').collect();
        let p_labels: Vec<&str> = p.split('.').collect();
        if labels_match_glob_slice(&d_labels, &p_labels) {
            let lit_labels = p_labels.iter().filter(|&&l| !l.contains('*')).count() as u32;
            return Some(3000 + lit_labels * 64 + (p.len().min(255) as u32));
        }
        return None;
    }
    if d == p {
        return Some(4000 + (p.len().min(255) as u32));
    }
    None
}

/// Check whether `domain` matches any pattern in a (possibly comma-separated) Clash pattern string.
pub fn domain_matches_any_clash_pattern(domain: &str, raw_key: &str) -> bool {
    split_clash_pattern_list(raw_key)
        .iter()
        .any(|pat| domain_matches_clash_pattern(domain, pat).is_some())
}

type BootstrapCacheEntry = (Instant, u64, Vec<IpAddr>);

const UPSTREAM_429_COOLDOWN_MS: u64 = 15_000;
const UPSTREAM_TIMEOUT_COOLDOWN_MS: u64 = 30_000;

#[derive(Clone, Debug, Default)]
struct UpstreamHealthState {
    consecutive_failures: u32,
    cooldown_until_mono: Option<Instant>,
    cooldown_until_wall_ms: u64,
}

impl UpstreamHealthState {
    fn is_cooled_down(&self, now_mono: Instant, now_wall_ms: u64) -> bool {
        self.cooldown_until_mono
            .is_some_and(|until| now_mono < until && now_wall_ms < self.cooldown_until_wall_ms)
    }
}

/// Production Multi-Transport DNS Engine supporting:
/// - `fake-ip` (`198.18.0.0/15`) and `redir-host` / `normal` (Real-IP) modes
/// - `udp://` (with RFC 1035 `TC=1` -> TCP fallback), `tcp://`, `tls://` (DoT), and `https://` (DoH RFC 8484 HTTP/1.1 + HTTP/2)
/// - Clash Meta / Mihomo `nameserver-policy`, `proxy-server-nameserver`, `proxy-server-nameserver-policy`, and static `hosts`
/// - Strict literal-IP `default-nameserver` bootstrap separation (preventing OS resolver leaks)
/// - Configurable `dns.ipv6` policy
/// - TTL-aware positive & negative (`NXDOMAIN` / `NODATA`) caching + explicit `flush_cache()` invalidation
/// - Local UDP and TCP DNS listeners
pub struct FakeIpDnsEngine {
    enabled: bool,
    fake_ip_mode: bool,
    ipv6: bool,
    use_hosts: bool,
    direct_nameserver_follow_policy: bool,
    enhanced_mode: String,
    net: Ipv4Net,
    filters: Vec<String>,
    hosts_rules: Vec<CompiledHostsRule>,
    bootstrap_servers: Vec<BootstrapDnsServer>,
    proxy_upstreams: Vec<DnsUpstream>,
    proxy_policy_rules: Vec<CompiledPolicyRule>,
    direct_upstreams: Vec<DnsUpstream>,
    upstreams: Vec<DnsUpstream>,
    fallbacks: Vec<DnsUpstream>,
    policy_rules: Vec<CompiledPolicyRule>,
    literal_nameservers: Vec<SocketAddr>,
    extra_ca_der: Vec<CertificateDer<'static>>,
    pool: Mutex<PoolInner>,
    real_ip_cache: Mutex<LruCache<String, CachedIpResolution>>,
    direct_ip_cache: Mutex<LruCache<String, CachedIpResolution>>,
    proxy_ip_cache: Mutex<LruCache<String, CachedIpResolution>>,
    packet_cache: Mutex<LruCache<(String, u16, u16), CachedWirePacket>>,
    bootstrap_cache: Mutex<LruCache<String, BootstrapCacheEntry>>,
    upstream_health: DashMap<DnsUpstream, UpstreamHealthState>,
    inflight_real: InflightMap,
    inflight_direct: InflightMap,
    inflight_proxy: InflightMap,
    inflight_bootstrap: InflightMap,
    cache_epoch: AtomicU64,
    total_queries: AtomicU64,
    fake_ip_hits: AtomicU64,
    cache_hits: AtomicU64,
    resolver_cache_hits: AtomicU64,
    suppressed_queries: AtomicU64,
    nxdomain_hits: AtomicU64,
    upstream_queries: AtomicU64,
    upstream_errors: AtomicU64,
    upstream_total_ms: AtomicU64,
    upstream_max_ms: AtomicU64,
    dirty_revision: AtomicU64,
    persisted_revision: AtomicU64,
    save_lock: Mutex<()>,
    assignment_notify: Arc<Notify>,
    #[cfg(test)]
    system_dns_provider: Mutex<Option<TestSystemDnsProvider>>,
    #[cfg(test)]
    system_dns_test_cache: Mutex<Option<(u64, Vec<SocketAddr>)>>,
}

#[cfg(test)]
type TestSystemDnsProvider = Arc<dyn Fn() -> Vec<SocketAddr> + Send + Sync>;

impl FakeIpDnsEngine {
    pub fn new(cfg: &DnsConfig) -> Result<Self> {
        Self::with_extra_ca(cfg, &[])
    }

    pub fn with_extra_ca(
        cfg: &DnsConfig,
        extra_ca_der: &[CertificateDer<'static>],
    ) -> Result<Self> {
        let net = cfg.parsed_fake_ip_net()?;
        let raw_mode = cfg.enhanced_mode.trim().to_ascii_lowercase();
        let mode_lc = match raw_mode.as_str() {
            "mapping" => "fake-ip".to_string(),
            "passthrough" | "hosts" | "" => "normal".to_string(),
            "fake-ip" | "redir-host" | "normal" => raw_mode,
            _ => {
                return Err(ProxyError::Config(format!(
                    "unsupported dns.enhanced-mode '{}' (expected 'fake-ip', 'redir-host', or 'normal')",
                    cfg.enhanced_mode
                )));
            }
        };
        let fake_ip_mode = mode_lc == "fake-ip";

        let mut hosts_rules = Vec::new();
        let mut sorted_hosts_keys: Vec<&String> = cfg.hosts.keys().collect();
        sorted_hosts_keys.sort();
        for raw_key in sorted_hosts_keys {
            let Some(ip_strs) = cfg.hosts.get(raw_key) else {
                continue;
            };
            let mut ips = Vec::new();
            for s in ip_strs {
                if s.trim().is_empty() {
                    continue;
                }
                let ip = crate::config::parse_hosts_ip_entry(s).ok_or_else(|| {
                    ProxyError::Config(format!("invalid IP address '{s}' in hosts for '{raw_key}'"))
                })?;
                if !net.contains(&match ip {
                    IpAddr::V4(v4) => v4,
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or(Ipv4Addr::UNSPECIFIED),
                }) && !ips.contains(&ip)
                {
                    ips.push(ip);
                }
            }
            if ips.is_empty() {
                continue;
            }
            for pat in split_clash_pattern_list(raw_key) {
                hosts_rules.push(CompiledHostsRule {
                    pattern: pat,
                    ips: ips.clone(),
                });
            }
        }

        let mut bootstrap_servers = Vec::new();
        for b in &cfg.default_nameserver {
            if !b.trim().is_empty() {
                let parsed = BootstrapDnsServer::parse(b)?;
                if !bootstrap_servers.contains(&parsed) {
                    bootstrap_servers.push(parsed);
                }
            }
        }

        let mut literal_nameservers = Vec::new();
        let mut record_literal_ns = |up: &DnsUpstream| {
            if let Some(sa) = up.literal_socket_addr()
                && !literal_nameservers.contains(&sa)
            {
                literal_nameservers.push(sa);
            }
        };

        let mut proxy_upstreams = Vec::new();
        for ns in &cfg.proxy_server_nameserver {
            if ns.trim().is_empty() {
                continue;
            }
            let parsed = DnsUpstream::parse(ns)?;
            record_literal_ns(&parsed);
            if !proxy_upstreams.contains(&parsed) {
                proxy_upstreams.push(parsed);
            }
        }

        let mut direct_upstreams = Vec::new();
        for dns_str in &cfg.direct_nameserver {
            if dns_str.trim().is_empty() {
                continue;
            }
            let parsed = DnsUpstream::parse(dns_str)?;
            record_literal_ns(&parsed);
            if !direct_upstreams.contains(&parsed) {
                direct_upstreams.push(parsed);
            }
        }

        let mut upstreams = Vec::new();
        for ns in &cfg.nameserver {
            if ns.trim().is_empty() {
                continue;
            }
            let parsed = DnsUpstream::parse(ns)?;
            record_literal_ns(&parsed);
            if !upstreams.contains(&parsed) {
                upstreams.push(parsed);
            }
        }

        let mut fallbacks = Vec::new();
        for fb in &cfg.fallback {
            if fb.trim().is_empty() {
                continue;
            }
            let parsed = DnsUpstream::parse(fb)?;
            record_literal_ns(&parsed);
            if !fallbacks.contains(&parsed) {
                fallbacks.push(parsed);
            }
        }

        let compile_policy_map = |policy_map: &HashMap<String, Vec<String>>,
                                  record_ns: &mut dyn FnMut(&DnsUpstream)|
         -> Result<Vec<CompiledPolicyRule>> {
            let mut keys: Vec<&String> = policy_map.keys().collect();
            keys.sort();
            let mut compiled = Vec::new();
            for raw_key in keys {
                let Some(ns_list) = policy_map.get(raw_key) else {
                    continue;
                };
                let mut ups = Vec::new();
                for ns in ns_list {
                    if ns.trim().is_empty() {
                        continue;
                    }
                    let parsed = DnsUpstream::parse(ns)?;
                    record_ns(&parsed);
                    if !ups.contains(&parsed) {
                        ups.push(parsed);
                    }
                }
                if ups.is_empty() {
                    continue;
                }
                for pat in split_clash_pattern_list(raw_key) {
                    compiled.push(CompiledPolicyRule {
                        pattern: pat,
                        upstreams: ups.clone(),
                    });
                }
            }
            Ok(compiled)
        };

        let policy_rules = compile_policy_map(&cfg.nameserver_policy, &mut record_literal_ns)?;
        let proxy_policy_rules =
            compile_policy_map(&cfg.proxy_server_nameserver_policy, &mut record_literal_ns)?;

        let host_covered_by_static_hosts = |domain: &str| -> bool {
            cfg.use_hosts
                && hosts_rules
                    .iter()
                    .any(|r| domain_matches_clash_pattern(domain, &r.pattern).is_some())
        };

        let upstream_needs_bootstrap = |u: &DnsUpstream| -> bool {
            if !u.requires_bootstrap() {
                return false;
            }
            match u.endpoint_host() {
                DnsEndpointHost::Ip(_) | DnsEndpointHost::System => false,
                DnsEndpointHost::Domain(ref d) => {
                    d != "localhost" && !host_covered_by_static_hosts(d)
                }
            }
        };

        // Enforce strict bootstrap separation: if any DoT/DoH upstream uses a domain hostname
        // not statically resolved via `hosts`, `default-nameserver` MUST contain at least one literal-IP bootstrap server!
        let any_needs_bootstrap = proxy_upstreams.iter().any(&upstream_needs_bootstrap)
            || direct_upstreams.iter().any(&upstream_needs_bootstrap)
            || upstreams.iter().any(&upstream_needs_bootstrap)
            || fallbacks.iter().any(&upstream_needs_bootstrap)
            || policy_rules
                .iter()
                .flat_map(|r| r.upstreams.iter())
                .any(&upstream_needs_bootstrap)
            || proxy_policy_rules
                .iter()
                .flat_map(|r| r.upstreams.iter())
                .any(&upstream_needs_bootstrap);

        if any_needs_bootstrap && bootstrap_servers.is_empty() {
            return Err(ProxyError::Config(
                "DoH/DoT hostname in dns.nameserver/fallback requires at least one literal-IP dns.default-nameserver".into(),
            ));
        }

        Ok(Self {
            enabled: cfg.enable,
            fake_ip_mode,
            ipv6: cfg.ipv6,
            use_hosts: cfg.use_hosts,
            direct_nameserver_follow_policy: cfg.direct_nameserver_follow_policy,
            enhanced_mode: mode_lc,
            net,
            filters: cfg.fake_ip_filter.clone(),
            hosts_rules,
            bootstrap_servers,
            proxy_upstreams,
            proxy_policy_rules,
            direct_upstreams,
            upstreams,
            fallbacks,
            policy_rules,
            literal_nameservers,
            extra_ca_der: extra_ca_der.to_vec(),
            pool: Mutex::new(PoolInner::new(net, 16_384)),
            real_ip_cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(4096).expect("non-zero cache size"),
            )),
            direct_ip_cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(4096).expect("non-zero cache size"),
            )),
            proxy_ip_cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(1024).expect("non-zero cache size"),
            )),
            packet_cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(4096).expect("non-zero cache size"),
            )),
            bootstrap_cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(256).expect("non-zero cache size"),
            )),
            upstream_health: DashMap::new(),
            inflight_real: DashMap::new(),
            inflight_direct: DashMap::new(),
            inflight_proxy: DashMap::new(),
            inflight_bootstrap: DashMap::new(),
            cache_epoch: AtomicU64::new(0),
            total_queries: AtomicU64::new(0),
            fake_ip_hits: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            resolver_cache_hits: AtomicU64::new(0),
            suppressed_queries: AtomicU64::new(0),
            nxdomain_hits: AtomicU64::new(0),
            upstream_queries: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
            upstream_total_ms: AtomicU64::new(0),
            upstream_max_ms: AtomicU64::new(0),
            dirty_revision: AtomicU64::new(0),
            persisted_revision: AtomicU64::new(0),
            save_lock: Mutex::new(()),
            assignment_notify: Arc::new(Notify::new()),
            #[cfg(test)]
            system_dns_provider: Mutex::new(None),
            #[cfg(test)]
            system_dns_test_cache: Mutex::new(None),
        })
    }

    /// Preserve active Fake-IP <-> domain mappings across a config hot-reload when `fake-ip-range`
    /// overlaps (e.g., `198.18.0.0/16` <-> `198.18.0.0/15`). Out-of-range IPs are skipped per entry.
    pub fn import_entries_from(&self, prev: &FakeIpDnsEngine) {
        self.total_queries
            .store(prev.total_queries(), Ordering::Relaxed);
        self.fake_ip_hits
            .store(prev.fake_ip_hits.load(Ordering::Relaxed), Ordering::Relaxed);
        self.cache_hits
            .store(prev.cache_hits.load(Ordering::Relaxed), Ordering::Relaxed);
        self.resolver_cache_hits.store(
            prev.resolver_cache_hits.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.suppressed_queries.store(
            prev.suppressed_queries.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.nxdomain_hits.store(
            prev.nxdomain_hits.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.upstream_queries.store(
            prev.upstream_queries.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.upstream_errors.store(
            prev.upstream_errors.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.upstream_total_ms.store(
            prev.upstream_total_ms.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.upstream_max_ms.store(
            prev.upstream_max_ms.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        if !crate::config::ipv4_nets_overlap(prev.net, self.net) {
            return;
        }
        let prev_unpersisted = prev.has_unpersisted_entries();
        let entries = prev.entries_snapshot();
        let mut imported = 0usize;
        let should_mark_dirty = {
            let mut guard = self.pool.lock();
            for entry in entries.into_iter().rev() {
                if let Ok(v4) = entry.ip.parse::<Ipv4Addr>()
                    && !self.should_bypass_fake_ip(&entry.domain)
                    && guard.insert_preserved(v4, &entry.domain, self.net)
                {
                    imported += 1;
                }
            }
            let mark_dirty = prev_unpersisted || (prev.net != self.net && imported > 0);
            if mark_dirty {
                self.dirty_revision.fetch_add(1, Ordering::AcqRel);
            }
            mark_dirty
        };
        if should_mark_dirty {
            self.assignment_notify.notify_one();
        }
    }

    /// Export non-expired positive `proxy_ip_cache` and `bootstrap_cache` entries (e.g. from an offline
    /// Android latency-test router right before starting the VPN engine with identical DNS config).
    pub fn export_positive_proxy_cache_seed(&self) -> PositiveDnsCacheSeed {
        let now = Instant::now();
        let now_wall = current_epoch_ms();
        let proxy_entries = self
            .proxy_ip_cache
            .lock()
            .iter()
            .filter_map(|(k, v)| match v {
                CachedIpResolution::Positive {
                    expires_at,
                    expires_wall_ms,
                    ips,
                    ..
                } if *expires_at > now && *expires_wall_ms > now_wall && !ips.is_empty() => {
                    Some((k.clone(), *expires_at, *expires_wall_ms, ips.clone()))
                }
                _ => None,
            })
            .collect();
        let bootstrap_entries = self
            .bootstrap_cache
            .lock()
            .iter()
            .filter(|(_, (expires_at, expires_wall_ms, ips))| {
                *expires_at > now && *expires_wall_ms > now_wall && !ips.is_empty()
            })
            .map(|(k, (expires_at, expires_wall_ms, ips))| {
                (k.clone(), *expires_at, *expires_wall_ms, ips.clone())
            })
            .collect();
        PositiveDnsCacheSeed {
            proxy_entries,
            bootstrap_entries,
        }
    }

    /// Seed non-expired positive `proxy_ip_cache` and `bootstrap_cache` entries from a prior verified engine.
    pub fn seed_positive_proxy_cache(&self, seed: PositiveDnsCacheSeed) {
        let now = Instant::now();
        let now_wall = current_epoch_ms();
        let want_ipv6 = self.direct_ipv6_enabled();
        if !seed.bootstrap_entries.is_empty() {
            let mut bguard = self.bootstrap_cache.lock();
            for (domain, expires_at, expires_wall_ms, ips) in
                seed.bootstrap_entries.into_iter().rev()
            {
                if expires_at <= now || expires_wall_ms <= now_wall || bguard.contains(&domain) {
                    continue;
                }
                let valid: Vec<IpAddr> = ips
                    .into_iter()
                    .filter(|ip| (!ip.is_ipv6() || want_ipv6) && !self.is_fake_ip(*ip))
                    .collect();
                if !valid.is_empty() {
                    bguard.put(domain, (expires_at, expires_wall_ms, valid));
                }
            }
        }
        if !seed.proxy_entries.is_empty() {
            let mut pguard = self.proxy_ip_cache.lock();
            for (domain, expires_at, expires_wall_ms, ips) in seed.proxy_entries.into_iter().rev() {
                if expires_at <= now || expires_wall_ms <= now_wall || pguard.contains(&domain) {
                    continue;
                }
                let mut valid: Vec<IpAddr> = ips
                    .iter()
                    .copied()
                    .filter(|ip| (!ip.is_ipv6() || want_ipv6) && !self.is_fake_ip(*ip))
                    .collect();
                if valid.is_empty() {
                    valid = ips.into_iter().filter(|ip| !self.is_fake_ip(*ip)).collect();
                }
                if !valid.is_empty() {
                    pguard.put(
                        domain,
                        CachedIpResolution::Positive {
                            expires_at,
                            expires_wall_ms,
                            stale_until: expires_at
                                + Duration::from_secs(STALE_IF_ERROR_MAX_AGE_SECS),
                            stale_until_wall_ms: expires_wall_ms
                                .saturating_add(STALE_IF_ERROR_MAX_AGE_SECS * 1_000),
                            ips: valid,
                        },
                    );
                }
            }
        }
    }

    /// Proactively warm or refresh `proxy_ip_cache` for a proxy server hostname when missing or `< 25s` TTL remains.
    /// Preserves any still-usable positive entry in-place so concurrent dials receive instant cache
    /// hits and RFC 8767 `stale-if-error` fallback remains intact if upstream transiently fails.
    pub async fn prewarm_proxy_server_ips(&self, host: &str) -> Result<Vec<IpAddr>> {
        let want_ipv6 = self.direct_ipv6_enabled();
        let clean = host
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if clean.is_empty()
            || clean.parse::<IpAddr>().is_ok()
            || clean == "localhost"
            || self
                .lookup_static_hosts_for_endpoint(&clean, want_ipv6)
                .is_some()
        {
            return self.resolve_proxy_server_ips(host).await;
        }

        let now = Instant::now();
        let now_wall = current_epoch_ms();
        {
            let mut guard = self.proxy_ip_cache.lock();
            if let Some(CachedIpResolution::Positive {
                expires_at,
                expires_wall_ms,
                ips,
                ..
            }) = guard.get(&clean).cloned()
                && expires_at.saturating_duration_since(now) > Duration::from_secs(25)
                && expires_wall_ms.saturating_sub(now_wall) > 25_000
            {
                if want_ipv6 {
                    return Ok(ips);
                }
                let v4_only: Vec<IpAddr> = ips.iter().copied().filter(IpAddr::is_ipv4).collect();
                if !v4_only.is_empty() {
                    return Ok(v4_only);
                }
            }
        }

        // Do NOT pop the existing `Positive` entry before refreshing: pass `force_refresh = true`
        // so upstream is queried while concurrent non-prewarm callers still hit the valid cache
        // entry and `try_serve_stale_on_error` rescues transient upstream failures atomically.
        self.resolve_proxy_server_ips_inner(host, true).await
    }

    #[inline]
    pub fn current_cache_epoch(&self) -> u64 {
        self.cache_epoch.load(Ordering::Acquire)
    }

    fn put_ip_cache_if_epoch(
        &self,
        cache: &Mutex<LruCache<String, CachedIpResolution>>,
        expected_epoch: u64,
        key: String,
        entry: CachedIpResolution,
    ) {
        let mut guard = cache.lock();
        if self.cache_epoch.load(Ordering::Acquire) == expected_epoch {
            guard.put(key, entry);
        }
    }

    fn put_packet_cache_if_epoch(
        &self,
        expected_epoch: u64,
        key: (String, u16, u16),
        entry: CachedWirePacket,
    ) {
        let mut guard = self.packet_cache.lock();
        if self.cache_epoch.load(Ordering::Acquire) == expected_epoch {
            guard.put(key, entry);
        }
    }

    fn put_bootstrap_cache_if_epoch(
        &self,
        expected_epoch: u64,
        key: String,
        entry: BootstrapCacheEntry,
    ) {
        let mut guard = self.bootstrap_cache.lock();
        if self.cache_epoch.load(Ordering::Acquire) == expected_epoch {
            guard.put(key, entry);
        }
    }

    /// Clear engine-local positive/negative DNS caches without evicting process-wide DoT/DoH pools.
    /// Increments `cache_epoch` BEFORE acquiring cache locks so in-flight queries from the previous
    /// network generation cannot write stale results back or coalesce with new queries, while keeping
    /// Fake-IP <-> domain mappings in `self.pool` intact.
    pub fn clear_local_caches(&self) {
        self.cache_epoch.fetch_add(1, Ordering::SeqCst);
        self.real_ip_cache.lock().clear();
        self.direct_ip_cache.lock().clear();
        self.proxy_ip_cache.lock().clear();
        self.packet_cache.lock().clear();
        self.bootstrap_cache.lock().clear();
        self.upstream_health.clear();
        #[cfg(test)]
        {
            *self.system_dns_test_cache.lock() = None;
        }
    }

    #[cfg(test)]
    pub fn set_system_dns_provider_for_test<F>(&self, provider: F)
    where
        F: Fn() -> Vec<SocketAddr> + Send + Sync + 'static,
    {
        *self.system_dns_provider.lock() = Some(Arc::new(provider));
        *self.system_dns_test_cache.lock() = None;
    }

    fn resolve_effective_system_dns_servers(&self) -> Vec<SocketAddr> {
        #[cfg(test)]
        {
            let provider = self.system_dns_provider.lock().clone();
            if let Some(prov) = provider {
                let epoch = self.current_cache_epoch();
                {
                    let guard = self.system_dns_test_cache.lock();
                    if let Some((cached_epoch, ref servers)) = *guard
                        && cached_epoch == epoch
                    {
                        return servers.clone();
                    }
                }
                let servers = prov();
                *self.system_dns_test_cache.lock() = Some((epoch, servers.clone()));
                return servers;
            }
        }
        crate::dns::upstream::resolve_system_dns_servers(Some(self.net))
    }

    /// Flush positive/negative DNS resolution caches, wire packet caches, and pooled DoT/DoH sockets.
    pub fn flush_cache(&self) {
        self.clear_local_caches();
        clear_dns_upstream_pools();
    }

    /// Clear transient upstream health cooldowns and short-lived `TransientFailure` / SERVFAIL
    /// cache entries while preserving warm positive and authoritative `NXDOMAIN` records (e.g.
    /// when waking from Android screen-off / OEM background-data sleep).
    pub fn clear_transient_failure_state(&self) {
        fn purge_transient_ip_entries(cache: &Mutex<LruCache<String, CachedIpResolution>>) {
            let mut guard = cache.lock();
            let transient_keys: Vec<String> = guard
                .iter()
                .filter(|(_, v)| matches!(v, CachedIpResolution::TransientFailure { .. }))
                .map(|(k, _)| k.clone())
                .collect();
            for key in transient_keys {
                guard.pop(&key);
            }
        }

        self.upstream_health.clear();
        purge_transient_ip_entries(&self.real_ip_cache);
        purge_transient_ip_entries(&self.direct_ip_cache);
        purge_transient_ip_entries(&self.proxy_ip_cache);

        let mut pkt_guard = self.packet_cache.lock();
        let transient_pkt_keys: Vec<(String, u16, u16)> = pkt_guard
            .iter()
            .filter(|(_, v)| v.wire.len() >= 4 && matches!(v.wire[3] & 0x0f, 2 | 5))
            .map(|(k, _)| k.clone())
            .collect();
        for key in transient_pkt_keys {
            pkt_guard.pop(&key);
        }
    }

    pub fn cached_record_count(&self) -> usize {
        self.real_ip_cache.lock().len()
            + self.direct_ip_cache.lock().len()
            + self.proxy_ip_cache.lock().len()
            + self.packet_cache.lock().len()
    }

    pub fn fake_ip_net(&self) -> Ipv4Net {
        self.net
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn is_fake_ip_mode(&self) -> bool {
        self.enabled && self.fake_ip_mode
    }

    pub fn ipv6_enabled(&self) -> bool {
        self.ipv6
    }

    #[inline]
    fn direct_ipv6_enabled(&self) -> bool {
        self.ipv6 && crate::platform::socket_protect::is_direct_ipv6_reachable()
    }

    pub fn enhanced_mode(&self) -> &str {
        &self.enhanced_mode
    }

    pub fn nameservers(&self) -> &[SocketAddr] {
        &self.literal_nameservers
    }

    /// Return all literal upstream & bootstrap DNS IPs so OS TUN routes can explicitly exclude them.
    pub fn upstream_bypass_ips(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for b in &self.bootstrap_servers {
            if !self.is_fake_ip(b.ip()) && !out.contains(&b.ip()) {
                out.push(b.ip());
            }
        }
        for sa in &self.literal_nameservers {
            if !self.is_fake_ip(sa.ip()) && !out.contains(&sa.ip()) {
                out.push(sa.ip());
            }
        }
        out
    }

    pub fn gateway_ipv4(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.net.network()).saturating_add(1))
    }

    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.net.contains(&v4),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(|v4| self.net.contains(&v4)),
        }
    }

    pub fn should_bypass_fake_ip(&self, domain: &str) -> bool {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() || d.parse::<IpAddr>().is_ok() {
            return true;
        }
        if self.use_hosts && self.lookup_static_hosts_raw(&d).is_some() {
            return true;
        }
        self.filters
            .iter()
            .any(|pat| domain_matches_any_clash_pattern(&d, pat))
    }

    fn lookup_static_hosts_raw(&self, normalized: &str) -> Option<&[IpAddr]> {
        if !self.use_hosts || self.hosts_rules.is_empty() {
            return None;
        }
        let mut best: Option<(u32, &str, &[IpAddr])> = None;
        for rule in &self.hosts_rules {
            if let Some(score) = domain_matches_clash_pattern(normalized, &rule.pattern) {
                let replace = match best {
                    None => true,
                    Some((best_score, best_pat, _)) => {
                        score > best_score
                            || (score == best_score && rule.pattern.as_str() < best_pat)
                    }
                };
                if replace {
                    best = Some((score, rule.pattern.as_str(), rule.ips.as_slice()));
                }
            }
        }
        best.map(|(_, _, ips)| ips)
    }

    fn lookup_static_hosts_filtered(
        &self,
        normalized: &str,
        want_ipv6: bool,
    ) -> Option<Vec<IpAddr>> {
        let raw = self.lookup_static_hosts_raw(normalized)?;
        let filtered: Vec<IpAddr> = raw
            .iter()
            .copied()
            .filter(|ip| (!ip.is_ipv6() || want_ipv6) && !self.is_fake_ip(*ip))
            .collect();
        if filtered.is_empty() {
            None
        } else {
            Some(filtered)
        }
    }

    fn lookup_static_hosts_for_endpoint(
        &self,
        normalized: &str,
        want_ipv6: bool,
    ) -> Option<Vec<IpAddr>> {
        let raw = self.lookup_static_hosts_raw(normalized)?;
        let mut preferred: Vec<IpAddr> = raw
            .iter()
            .copied()
            .filter(|ip| (!ip.is_ipv6() || want_ipv6) && !self.is_fake_ip(*ip))
            .collect();
        if preferred.is_empty() {
            preferred = raw
                .iter()
                .copied()
                .filter(|ip| !self.is_fake_ip(*ip))
                .collect();
        }
        if preferred.is_empty() {
            None
        } else {
            Some(preferred)
        }
    }

    fn matching_policy_upstreams<'a>(
        rules: &'a [CompiledPolicyRule],
        normalized: &str,
    ) -> Option<&'a [DnsUpstream]> {
        if rules.is_empty() {
            return None;
        }
        let mut best: Option<(u32, &'a str, &'a [DnsUpstream])> = None;
        for rule in rules {
            if let Some(score) = domain_matches_clash_pattern(normalized, &rule.pattern) {
                let replace = match best {
                    None => true,
                    Some((best_score, best_pat, _)) => {
                        score > best_score
                            || (score == best_score && rule.pattern.as_str() < best_pat)
                    }
                };
                if replace {
                    best = Some((score, rule.pattern.as_str(), rule.upstreams.as_slice()));
                }
            }
        }
        best.map(|(_, _, ups)| ups)
    }

    pub fn assign_fake_ip(&self, domain: &str) -> Ipv4Addr {
        let (ip, newly_inserted) = {
            let mut guard = self.pool.lock();
            let res = guard.get_or_assign(domain);
            if res.1 {
                self.dirty_revision.fetch_add(1, Ordering::AcqRel);
            }
            res
        };
        if newly_inserted {
            self.assignment_notify.notify_one();
        }
        ip
    }

    /// Re-associate an unmapped Fake-IP inside `fake-ip-range` with a recovered hostname
    /// (for example from TLS ClientHello SNI or HTTP Host) without overwriting existing entries
    /// or corrupting an already-assigned primary Fake-IP for that domain.
    pub fn recover_unmapped_fake_ip(&self, ip: Ipv4Addr, domain: &str) -> bool {
        let recovered = {
            let mut guard = self.pool.lock();
            let ok = guard.recover_unmapped(ip, domain, self.net);
            if ok {
                self.dirty_revision.fetch_add(1, Ordering::AcqRel);
            }
            ok
        };
        if recovered {
            self.assignment_notify.notify_one();
        }
        recovered
    }

    pub fn has_unpersisted_entries(&self) -> bool {
        self.dirty_revision.load(Ordering::Acquire)
            > self.persisted_revision.load(Ordering::Acquire)
    }

    pub fn assignment_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.assignment_notify)
    }

    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(v4) if self.net.contains(&v4) => self.pool.lock().lookup_domain(v4),
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .filter(|v4| self.net.contains(v4))
                .and_then(|v4| self.pool.lock().lookup_domain(v4)),
            _ => None,
        }
    }

    pub fn lookup_ip(&self, domain: &str) -> Option<Ipv4Addr> {
        self.pool.lock().lookup_ip(domain)
    }

    pub fn restore_target(&self, target: &TargetAddr) -> (TargetAddr, Option<Ipv4Addr>) {
        let maybe_v4 = match target.host {
            HostName::Ip(IpAddr::V4(v4)) if self.net.contains(&v4) => Some(v4),
            HostName::Ip(IpAddr::V6(v6)) => v6.to_ipv4_mapped().filter(|v4| self.net.contains(v4)),
            _ => None,
        };
        if let Some(v4) = maybe_v4
            && let Some(domain) = self.pool.lock().lookup_domain(v4)
            && let Ok(restored) = TargetAddr::new_domain(domain, target.port)
        {
            return (restored, Some(v4));
        }
        (target.clone(), None)
    }

    pub fn is_unmapped_fake_ip(&self, target: &TargetAddr) -> bool {
        let maybe_v4 = match target.host {
            HostName::Ip(IpAddr::V4(v4)) if self.net.contains(&v4) => Some(v4),
            HostName::Ip(IpAddr::V6(v6)) => v6.to_ipv4_mapped().filter(|v4| self.net.contains(v4)),
            _ => None,
        };
        if let Some(v4) = maybe_v4 {
            return self.pool.lock().lookup_domain(v4).is_none();
        }
        false
    }

    fn lookup_cached_ips_with_pace(
        cache: &Mutex<LruCache<String, CachedIpResolution>>,
        normalized: &str,
        want_ipv6: bool,
        allow_ipv6_fallback: bool,
        pace_transient_failure: bool,
    ) -> (Option<Result<Vec<IpAddr>>>, Option<Duration>) {
        Self::lookup_cached_ips_with_pace_at(
            cache,
            normalized,
            want_ipv6,
            allow_ipv6_fallback,
            pace_transient_failure,
            Instant::now(),
            current_epoch_ms(),
        )
    }

    fn lookup_cached_ips_with_pace_at(
        cache: &Mutex<LruCache<String, CachedIpResolution>>,
        normalized: &str,
        want_ipv6: bool,
        allow_ipv6_fallback: bool,
        pace_transient_failure: bool,
        now: Instant,
        now_wall_ms: u64,
    ) -> (Option<Result<Vec<IpAddr>>>, Option<Duration>) {
        let Some(cached) = cache.lock().get(normalized).cloned() else {
            return (None, None);
        };
        match cached {
            CachedIpResolution::Positive {
                expires_at,
                expires_wall_ms,
                ips,
                ..
            } if now < expires_at && now_wall_ms < expires_wall_ms => {
                let res = if want_ipv6 {
                    Ok(ips)
                } else {
                    let v4_only: Vec<IpAddr> =
                        ips.iter().copied().filter(IpAddr::is_ipv4).collect();
                    if !v4_only.is_empty() {
                        Ok(v4_only)
                    } else if allow_ipv6_fallback && !ips.is_empty() {
                        Ok(ips)
                    } else {
                        Err(ProxyError::Dns(format!(
                            "DNS NODATA (cached IPv4) for '{normalized}'"
                        )))
                    }
                };
                (Some(res), None)
            }
            CachedIpResolution::Negative {
                expires_at,
                expires_wall_ms,
                nxdomain,
            } if now < expires_at && now_wall_ms < expires_wall_ms => (
                Some(if nxdomain {
                    Err(ProxyError::Dns(format!(
                        "DNS NXDOMAIN (cached) for '{normalized}'"
                    )))
                } else {
                    Err(ProxyError::Dns(format!(
                        "DNS NODATA (cached) for '{normalized}'"
                    )))
                }),
                None,
            ),
            CachedIpResolution::TransientFailure {
                expires_at,
                expires_wall_ms,
            } if now < expires_at && now_wall_ms < expires_wall_ms => {
                let delay = pace_transient_failure.then(|| {
                    let rem_mono = expires_at.saturating_duration_since(now);
                    let rem_wall =
                        Duration::from_millis(expires_wall_ms.saturating_sub(now_wall_ms));
                    rem_mono
                        .min(rem_wall)
                        .min(Duration::from_millis(FAKE_IP_TRANSIENT_FAILURE_PACE_MS))
                });
                (
                    Some(Err(ProxyError::Dns(format!(
                        "DNS SERVFAIL (cached) for '{normalized}'"
                    )))),
                    delay,
                )
            }
            _ => (None, None),
        }
    }

    fn lookup_cached_ips(
        cache: &Mutex<LruCache<String, CachedIpResolution>>,
        normalized: &str,
        want_ipv6: bool,
        allow_ipv6_fallback: bool,
    ) -> Option<Result<Vec<IpAddr>>> {
        Self::lookup_cached_ips_with_pace(cache, normalized, want_ipv6, allow_ipv6_fallback, false)
            .0
    }

    async fn lookup_cached_ips_paced(
        &self,
        cache: &Mutex<LruCache<String, CachedIpResolution>>,
        normalized: &str,
        want_ipv6: bool,
        allow_ipv6_fallback: bool,
    ) -> Option<Result<Vec<IpAddr>>> {
        let (outcome, delay) = Self::lookup_cached_ips_with_pace(
            cache,
            normalized,
            want_ipv6,
            allow_ipv6_fallback,
            self.is_fake_ip_mode(),
        );
        if let Some(d) = delay
            && !d.is_zero()
        {
            tokio::time::sleep(d).await;
        }
        outcome
    }

    /// RFC 8767 `stale-if-error` (`serve-expired`): when a refresh fails transiently (timeout /
    /// `SERVFAIL` / `REFUSED`, never authoritative `NXDOMAIN` or `NODATA`), serve a previously
    /// verified positive resolution within `STALE_IF_ERROR_MAX_AGE_SECS` and grant a brief grace TTL.
    fn try_serve_stale_on_error(
        cache: &Mutex<LruCache<String, CachedIpResolution>>,
        normalized: &str,
        want_ipv6: bool,
        allow_ipv6_fallback: bool,
    ) -> Option<Vec<IpAddr>> {
        Self::try_serve_stale_on_error_at(
            cache,
            normalized,
            want_ipv6,
            allow_ipv6_fallback,
            Instant::now(),
            current_epoch_ms(),
        )
    }

    fn try_serve_stale_on_error_at(
        cache: &Mutex<LruCache<String, CachedIpResolution>>,
        normalized: &str,
        want_ipv6: bool,
        allow_ipv6_fallback: bool,
        now: Instant,
        now_wall_ms: u64,
    ) -> Option<Vec<IpAddr>> {
        let mut guard = cache.lock();
        let (expires_at, expires_wall_ms, stale_until, stale_until_wall_ms, ips) =
            match guard.peek(normalized) {
                Some(CachedIpResolution::Positive {
                    expires_at,
                    expires_wall_ms,
                    stale_until,
                    stale_until_wall_ms,
                    ips,
                }) if now < *stale_until && now_wall_ms < *stale_until_wall_ms => (
                    *expires_at,
                    *expires_wall_ms,
                    *stale_until,
                    *stale_until_wall_ms,
                    ips.clone(),
                ),
                _ => return None,
            };
        let usable = if want_ipv6 {
            ips.clone()
        } else {
            let v4_only: Vec<IpAddr> = ips.iter().copied().filter(IpAddr::is_ipv4).collect();
            if !v4_only.is_empty() {
                v4_only
            } else if allow_ipv6_fallback && !ips.is_empty() {
                ips.clone()
            } else {
                return None;
            }
        };
        if usable.is_empty() {
            return None;
        }
        let grace_expires = expires_at
            .max((now + Duration::from_secs(STALE_IF_ERROR_GRACE_TTL_SECS)).min(stale_until));
        let grace_expires_wall_ms = expires_wall_ms.max(
            now_wall_ms
                .saturating_add(STALE_IF_ERROR_GRACE_TTL_SECS * 1_000)
                .min(stale_until_wall_ms),
        );
        guard.put(
            normalized.to_string(),
            CachedIpResolution::Positive {
                expires_at: grace_expires,
                expires_wall_ms: grace_expires_wall_ms,
                stale_until,
                stale_until_wall_ms,
                ips,
            },
        );
        Some(usable)
    }

    async fn query_bootstrap_qtype(&self, domain: &str, qtype: u16) -> Option<(u64, Vec<IpAddr>)> {
        let query = build_dns_query(rand::random(), domain, qtype);
        for bs in &self.bootstrap_servers {
            if self.is_fake_ip(bs.ip()) {
                continue;
            }
            if let Ok(resp) = bs.exchange_with_ca(&query, &self.extra_ca_der).await
                && let Ok(meta) = extract_dns_response_meta(&resp)
                && meta.rcode == 0
            {
                let ttl = meta
                    .min_ttl
                    .map_or(300u64, |t| u64::from(t).clamp(10, 3600));
                let mut found = Vec::new();
                for ans in meta.answers {
                    match ans {
                        DnsAnswerData::A(v4) => {
                            let ip = IpAddr::V4(v4);
                            if !self.is_fake_ip(ip) && !found.contains(&ip) {
                                found.push(ip);
                            }
                        }
                        DnsAnswerData::Aaaa(v6) => {
                            let ip = IpAddr::V6(v6);
                            if !self.is_fake_ip(ip) && !found.contains(&ip) {
                                found.push(ip);
                            }
                        }
                        DnsAnswerData::Txt(_) => {}
                    }
                }
                return Some((ttl, found));
            }
        }
        None
    }

    /// Resolve a DoT/DoH server's hostname strictly using static `hosts` (when `use-hosts: true`)
    /// or literal-IP `default-nameserver`s (never touching OS `getaddrinfo`, preventing DNS leaks and recursive TUN loops).
    async fn resolve_bootstrap_host(&self, host: &DnsEndpointHost) -> Result<Vec<IpAddr>> {
        match host {
            DnsEndpointHost::System => Ok(Vec::new()),
            DnsEndpointHost::Ip(ip) => {
                if self.is_fake_ip(*ip) {
                    return Err(ProxyError::Dns(format!(
                        "refusing Fake-IP {ip} as upstream DNS endpoint"
                    )));
                }
                Ok(vec![*ip])
            }
            DnsEndpointHost::Domain(domain) => {
                let want_ipv6 = self.direct_ipv6_enabled();
                let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                if norm == "localhost" {
                    return Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
                }
                if let Some(static_ips) = self.lookup_static_hosts_for_endpoint(&norm, want_ipv6) {
                    return Ok(static_ips);
                }
                let filter_bootstrap_ips = |ips: Vec<IpAddr>| -> Option<Vec<IpAddr>> {
                    if want_ipv6 {
                        return (!ips.is_empty()).then_some(ips);
                    }
                    let v4_only: Vec<IpAddr> = ips.into_iter().filter(IpAddr::is_ipv4).collect();
                    (!v4_only.is_empty()).then_some(v4_only)
                };
                if let Some((expires_at, expires_wall_ms, ips)) =
                    self.bootstrap_cache.lock().get(&norm).cloned()
                    && Instant::now() < expires_at
                    && current_epoch_ms() < expires_wall_ms
                    && let Some(valid) = filter_bootstrap_ips(ips)
                {
                    return Ok(valid);
                }

                let mut start_epoch = self.current_cache_epoch();
                let inflight_guard = match InflightLookupGuard::acquire(
                    &self.inflight_bootstrap,
                    (start_epoch, norm.clone(), want_ipv6),
                ) {
                    Ok(guard) => Some(guard),
                    Err(mut rx) => {
                        if let Some(outcome) = wait_for_inflight_outcome(&mut rx).await
                            && self.current_cache_epoch() == start_epoch
                        {
                            return outcome;
                        }
                        start_epoch = self.current_cache_epoch();
                        if let Some((expires_at, expires_wall_ms, ips)) =
                            self.bootstrap_cache.lock().get(&norm).cloned()
                            && Instant::now() < expires_at
                            && current_epoch_ms() < expires_wall_ms
                            && let Some(valid) = filter_bootstrap_ips(ips)
                        {
                            return Ok(valid);
                        }
                        None
                    }
                };

                if let Some((expires_at, expires_wall_ms, ips)) =
                    self.bootstrap_cache.lock().get(&norm).cloned()
                    && Instant::now() < expires_at
                    && current_epoch_ms() < expires_wall_ms
                    && let Some(valid) = filter_bootstrap_ips(ips)
                {
                    let res = Ok(valid);
                    if let Some(g) = inflight_guard {
                        g.finish(&res);
                    }
                    return res;
                }

                let (res_a, res_aaaa) = if want_ipv6 {
                    join_dual_stack_resolution(
                        self.query_bootstrap_qtype(&norm, QTYPE_A),
                        self.query_bootstrap_qtype(&norm, QTYPE_AAAA),
                        |r| r.as_ref().is_some_and(|(_, list)| !list.is_empty()),
                        |r| r.as_ref().is_some_and(|(_, list)| !list.is_empty()),
                        || None,
                        || None,
                    )
                    .await
                } else {
                    (self.query_bootstrap_qtype(&norm, QTYPE_A).await, None)
                };

                let mut ips = Vec::new();
                let mut min_ttl = 300u64;
                for (ttl, list) in [res_a, res_aaaa].into_iter().flatten() {
                    min_ttl = min_ttl.min(ttl);
                    for ip in list {
                        if (!ip.is_ipv6() || want_ipv6) && !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }

                if ips.is_empty() {
                    let res = Err(ProxyError::Dns(format!(
                        "default-nameserver bootstrap failed for DoH/DoT host '{domain}'"
                    )));
                    if let Some(g) = inflight_guard {
                        g.finish(&res);
                    }
                    return res;
                }

                self.put_bootstrap_cache_if_epoch(
                    start_epoch,
                    norm,
                    (
                        Instant::now() + Duration::from_secs(min_ttl),
                        current_epoch_ms().saturating_add(min_ttl.saturating_mul(1_000)),
                        ips.clone(),
                    ),
                );
                let res = Ok(ips);
                if let Some(g) = inflight_guard {
                    g.finish(&res);
                }
                res
            }
        }
    }

    fn record_upstream_outcome(
        &self,
        upstream: &DnsUpstream,
        res: &Result<Vec<u8>>,
        expected_epoch: u64,
    ) {
        match res {
            Ok(_) => {
                self.upstream_health.remove(upstream);
            }
            Err(err) => {
                if self.current_cache_epoch() != expected_epoch {
                    return;
                }
                let is_429 = matches!(err, ProxyError::Dns(msg) if msg.contains("HTTP status 429"));
                let is_transport_fail = matches!(err, ProxyError::Timeout | ProxyError::Io(_));
                if !is_429 && !is_transport_fail {
                    return;
                }
                if self.upstream_health.len() > 128 {
                    let now_m = Instant::now();
                    let now_w = current_epoch_ms();
                    self.upstream_health
                        .retain(|_, st| st.is_cooled_down(now_m, now_w));
                }
                let mut entry = self.upstream_health.entry(upstream.clone()).or_default();
                entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                if is_429 {
                    entry.cooldown_until_mono =
                        Some(Instant::now() + Duration::from_millis(UPSTREAM_429_COOLDOWN_MS));
                    entry.cooldown_until_wall_ms =
                        current_epoch_ms().saturating_add(UPSTREAM_429_COOLDOWN_MS);
                } else if entry.consecutive_failures >= 2 {
                    entry.cooldown_until_mono =
                        Some(Instant::now() + Duration::from_millis(UPSTREAM_TIMEOUT_COOLDOWN_MS));
                    entry.cooldown_until_wall_ms =
                        current_epoch_ms().saturating_add(UPSTREAM_TIMEOUT_COOLDOWN_MS);
                }
            }
        }
    }

    async fn exchange_single_upstream(
        &self,
        upstream: &DnsUpstream,
        raw_query: &[u8],
    ) -> Result<Vec<u8>> {
        let start_epoch = self.current_cache_epoch();
        let outcome = async {
            let resp = if matches!(upstream, DnsUpstream::System) {
                let servers = self.resolve_effective_system_dns_servers();
                Box::pin(crate::dns::upstream::exchange_system_dns_servers(
                    &servers, raw_query,
                ))
                .await?
            } else {
                let ips = Box::pin(self.resolve_bootstrap_host(&upstream.endpoint_host())).await?;
                Box::pin(upstream.exchange(&ips, raw_query, &self.extra_ca_der)).await?
            };
            if let Some(&flags_hi) = resp.get(2)
                && (flags_hi & 0x02) != 0
            {
                return Err(ProxyError::Dns(
                    "upstream DNS response remained truncated (TC=1)".into(),
                ));
            }
            if let Some(&flags_lo) = resp.get(3) {
                let rcode = flags_lo & 0x0F;
                if rcode == 2 || rcode == 5 {
                    return Err(ProxyError::Dns(format!(
                        "upstream DNS returned RCODE {rcode}"
                    )));
                }
            }
            Ok(resp)
        }
        .await;
        self.record_upstream_outcome(upstream, &outcome, start_epoch);
        outcome
    }

    async fn exchange_hedged_pair(
        &self,
        u0: &DnsUpstream,
        u1: &DnsUpstream,
        raw_query: &[u8],
        stagger: Duration,
    ) -> Result<Vec<u8>> {
        let mut fut0 = Box::pin(self.exchange_single_upstream(u0, raw_query));
        let mut hedge_delay = std::pin::pin!(tokio::time::sleep(stagger));

        tokio::select! {
            res0 = &mut fut0 => {
                match res0 {
                    Ok(resp) => Ok(resp),
                    Err(_e0) => Box::pin(self.exchange_single_upstream(u1, raw_query)).await,
                }
            }
            _ = &mut hedge_delay => {
                let mut fut1 = Box::pin(self.exchange_single_upstream(u1, raw_query));
                tokio::select! {
                    res0 = &mut fut0 => {
                        match res0 {
                            Ok(resp) => Ok(resp),
                            Err(_e0) => fut1.await,
                        }
                    }
                    res1 = &mut fut1 => {
                        match res1 {
                            Ok(resp) => Ok(resp),
                            Err(e1) => match fut0.await {
                                Ok(resp) => Ok(resp),
                                Err(_e0) => Err(e1),
                            },
                        }
                    }
                }
            }
        }
    }

    async fn exchange_upstream_refs(
        &self,
        refs: &[&DnsUpstream],
        raw_query: &[u8],
    ) -> Result<Vec<u8>> {
        let mut last_err = ProxyError::Dns("no DNS upstreams configured".into());
        let mut remaining = refs;
        // Hedge up to three consecutive upstream pairs (e.g. `[UDP1, UDP2, DoH1, DoH2, DoT1, DoT2]`
        // in `direct-nameserver` / `nameserver`) so port-53 blackholes or rate-limited DoH servers
        // never serialize into cascading timeouts inside the 15s dial budget.
        for pair_idx in 0..3 {
            if remaining.len() < 2 {
                break;
            }
            let stagger = if pair_idx == 0
                && matches!(
                    (remaining[0], remaining[1]),
                    (DnsUpstream::Udp(_), DnsUpstream::Udp(_))
                ) {
                Duration::from_millis(250)
            } else {
                Duration::from_millis(350)
            };
            match self
                .exchange_hedged_pair(remaining[0], remaining[1], raw_query, stagger)
                .await
            {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    last_err = e;
                    remaining = &remaining[2..];
                }
            }
        }

        for upstream in remaining {
            match Box::pin(self.exchange_single_upstream(upstream, raw_query)).await {
                Ok(resp) => return Ok(resp),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    async fn exchange_with_upstream_slice(
        &self,
        slice: &[DnsUpstream],
        raw_query: &[u8],
    ) -> Result<Vec<u8>> {
        self.upstream_queries.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();
        let record_ok = |resp: Vec<u8>| -> Result<Vec<u8>> {
            let ms = started.elapsed().as_millis() as u64;
            self.upstream_total_ms.fetch_add(ms, Ordering::Relaxed);
            self.upstream_max_ms.fetch_max(ms, Ordering::Relaxed);
            Ok(resp)
        };

        let now_mono = Instant::now();
        let now_wall = current_epoch_ms();
        let mut healthy: Vec<&DnsUpstream> = Vec::with_capacity(slice.len());
        let mut cooled: Vec<&DnsUpstream> = Vec::new();
        for u in slice {
            if self
                .upstream_health
                .get(u)
                .is_some_and(|st| st.is_cooled_down(now_mono, now_wall))
            {
                cooled.push(u);
            } else {
                healthy.push(u);
            }
        }

        let mut last_err = ProxyError::Dns("no DNS upstreams configured".into());
        if !healthy.is_empty() {
            match self.exchange_upstream_refs(&healthy, raw_query).await {
                Ok(resp) => return record_ok(resp),
                Err(e) => last_err = e,
            }
        }
        // Fallback safety net: if every healthy upstream failed (or all upstreams are currently
        // cooled down), still attempt the cooled-down upstreams so we never starve or fail early.
        if !cooled.is_empty() {
            match self.exchange_upstream_refs(&cooled, raw_query).await {
                Ok(resp) => return record_ok(resp),
                Err(e) => last_err = e,
            }
        }
        self.upstream_errors.fetch_add(1, Ordering::Relaxed);
        Err(last_err)
    }

    async fn exchange_with_upstreams(&self, raw_query: &[u8]) -> Result<Vec<u8>> {
        match self
            .exchange_with_upstream_slice(&self.upstreams, raw_query)
            .await
        {
            Ok(resp) => Ok(resp),
            Err(primary_err) => {
                if self.fallbacks.is_empty() {
                    Err(primary_err)
                } else {
                    self.exchange_with_upstream_slice(&self.fallbacks, raw_query)
                        .await
                }
            }
        }
    }

    async fn query_slice_qtype(
        &self,
        slice: &[DnsUpstream],
        normalized: &str,
        qtype: u16,
    ) -> (Option<crate::dns::wire::DnsResponseMeta>, Option<String>) {
        let query = build_dns_query(rand::random(), normalized, qtype);
        match self.exchange_with_upstream_slice(slice, &query).await {
            Ok(resp) => match extract_dns_response_meta(&resp) {
                Ok(meta) => (Some(meta), None),
                Err(e) => (None, Some(e.to_string())),
            },
            Err(e) => (None, Some(e.to_string())),
        }
    }

    async fn query_upstream_qtype(
        &self,
        normalized: &str,
        qtype: u16,
    ) -> Option<crate::dns::wire::DnsResponseMeta> {
        let query = build_dns_query(rand::random(), normalized, qtype);
        let resp = self.exchange_with_upstreams(&query).await.ok()?;
        extract_dns_response_meta(&resp).ok()
    }

    fn meta_has_usable_ip(
        &self,
        meta: &Option<crate::dns::wire::DnsResponseMeta>,
        is_v6: bool,
    ) -> bool {
        meta.as_ref().is_some_and(|m| {
            !m.truncated
                && m.rcode == 0
                && m.answers.iter().any(|ans| match ans {
                    DnsAnswerData::A(v4) if !is_v6 => !self.is_fake_ip(IpAddr::V4(*v4)),
                    DnsAnswerData::Aaaa(v6) if is_v6 => !self.is_fake_ip(IpAddr::V6(*v6)),
                    _ => false,
                })
        })
    }

    fn collect_ips_from_metas(
        &self,
        metas: [Option<crate::dns::wire::DnsResponseMeta>; 2],
        want_ipv6: bool,
    ) -> (
        Vec<IpAddr>,
        Option<u64>,
        Option<u64>,
        bool,
        bool,
        Vec<String>,
    ) {
        let is_authoritative_reply = |meta: &Option<crate::dns::wire::DnsResponseMeta>| -> bool {
            meta.as_ref()
                .is_some_and(|m| !m.truncated && (m.rcode == 0 || m.rcode == 3))
        };
        let had_transient_family_error = if want_ipv6 {
            !is_authoritative_reply(&metas[0]) || !is_authoritative_reply(&metas[1])
        } else {
            !is_authoritative_reply(&metas[0])
        };

        let mut resolved = Vec::new();
        let mut cnames = Vec::new();
        let mut saw_nxdomain = false;
        let mut saw_nodata = false;
        let mut min_pos_ttl: Option<u64> = None;
        let mut min_neg_ttl: Option<u64> = None;

        for meta in metas.into_iter().flatten() {
            if meta.truncated {
                continue;
            }
            if meta.rcode == 3 {
                saw_nxdomain = true;
                if let Some(t) = meta.min_ttl {
                    let neg_t = if t == 0 {
                        0
                    } else {
                        u64::from(t).clamp(MIN_NXDOMAIN_TTL_SECS, MAX_NXDOMAIN_TTL_SECS)
                    };
                    min_neg_ttl = Some(min_neg_ttl.map_or(neg_t, |c| c.min(neg_t)));
                }
            } else if meta.rcode == 0 {
                for cname in meta.cname_targets {
                    let norm_c = cname.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !norm_c.is_empty() && !cnames.contains(&norm_c) {
                        cnames.push(norm_c);
                    }
                }
                if meta.answers.is_empty() {
                    if cnames.is_empty() {
                        saw_nodata = true;
                        if let Some(t) = meta.min_ttl {
                            let neg_t = if t == 0 {
                                0
                            } else {
                                u64::from(t).clamp(MIN_NEGATIVE_TTL_SECS, MAX_NEGATIVE_TTL_SECS)
                            };
                            min_neg_ttl = Some(min_neg_ttl.map_or(neg_t, |c| c.min(neg_t)));
                        }
                    } else if let Some(t) = meta.min_ttl {
                        let pos_t = if t == 0 {
                            0
                        } else {
                            u64::from(t).clamp(MIN_POSITIVE_TTL_SECS, MAX_POSITIVE_TTL_SECS)
                        };
                        min_pos_ttl = Some(min_pos_ttl.map_or(pos_t, |c| c.min(pos_t)));
                    }
                } else {
                    let pos_t = match meta.min_ttl {
                        Some(0) => 0,
                        other => u64::from(other.unwrap_or(60))
                            .clamp(MIN_POSITIVE_TTL_SECS, MAX_POSITIVE_TTL_SECS),
                    };
                    min_pos_ttl = Some(min_pos_ttl.map_or(pos_t, |c| c.min(pos_t)));
                    for ans in meta.answers {
                        match ans {
                            DnsAnswerData::A(v4) => {
                                let ip = IpAddr::V4(v4);
                                if !self.is_fake_ip(ip) && !resolved.contains(&ip) {
                                    resolved.push(ip);
                                }
                            }
                            DnsAnswerData::Aaaa(v6) if want_ipv6 => {
                                let ip = IpAddr::V6(v6);
                                if !self.is_fake_ip(ip) && !resolved.contains(&ip) {
                                    resolved.push(ip);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        // Never treat a single-family `NODATA` (e.g. IPv4-only domain returning empty `AAAA`) as
        // authoritative negative resolution when the sibling family (`A`) timed out or returned
        // `SERVFAIL` — otherwise `stale-if-error` is bypassed and the cache is poisoned for 60s.
        if resolved.is_empty() && !saw_nxdomain && had_transient_family_error {
            saw_nodata = false;
        }
        (
            resolved,
            min_pos_ttl,
            min_neg_ttl,
            saw_nxdomain,
            saw_nodata,
            cnames,
        )
    }

    async fn query_slice_ips(
        &self,
        slice: &[DnsUpstream],
        normalized: &str,
        want_ipv6: bool,
    ) -> (
        Vec<IpAddr>,
        Option<u64>,
        Option<u64>,
        bool,
        bool,
        Option<String>,
    ) {
        let mut current = normalized.to_string();
        let mut visited = std::collections::HashSet::with_capacity(6);
        visited.insert(current.clone());
        let mut agg_pos_ttl: Option<u64> = None;

        for _ in 0..5 {
            let (metas, err_detail) = if want_ipv6 {
                let ((m_a, e_a), (m_aaaa, e_aaaa)) = join_dual_stack_resolution(
                    self.query_slice_qtype(slice, &current, QTYPE_A),
                    self.query_slice_qtype(slice, &current, QTYPE_AAAA),
                    |(m, _)| self.meta_has_usable_ip(m, false),
                    |(m, _)| self.meta_has_usable_ip(m, true),
                    || (None, None),
                    || (None, None),
                )
                .await;
                ([m_a, m_aaaa], e_a.or(e_aaaa))
            } else {
                let (m_a, e_a) = self.query_slice_qtype(slice, &current, QTYPE_A).await;
                ([m_a, None], e_a)
            };
            let (resolved, pos_ttl, neg_ttl, saw_nx, saw_nodata, cnames) =
                self.collect_ips_from_metas(metas, want_ipv6);
            if let Some(pt) = pos_ttl {
                agg_pos_ttl = Some(agg_pos_ttl.map_or(pt, |c| c.min(pt)));
            }
            if !resolved.is_empty() {
                return (
                    resolved,
                    agg_pos_ttl,
                    neg_ttl,
                    saw_nx,
                    saw_nodata,
                    err_detail,
                );
            }
            if let Some(next_cname) = cnames.into_iter().find(|c| visited.insert(c.clone())) {
                if let Some(static_ips) = self.lookup_static_hosts_filtered(&next_cname, want_ipv6)
                    && !static_ips.is_empty()
                {
                    return (static_ips, agg_pos_ttl, None, false, false, None);
                }
                current = next_cname;
                continue;
            }
            return (
                resolved,
                agg_pos_ttl,
                neg_ttl,
                saw_nx,
                saw_nodata,
                err_detail,
            );
        }
        (Vec::new(), agg_pos_ttl, None, false, false, None)
    }

    async fn query_upstream_ips(
        &self,
        normalized: &str,
        want_ipv6: bool,
    ) -> (Vec<IpAddr>, Option<u64>, Option<u64>, bool, bool) {
        let mut current = normalized.to_string();
        let mut visited = std::collections::HashSet::with_capacity(6);
        visited.insert(current.clone());
        let mut agg_pos_ttl: Option<u64> = None;

        for _ in 0..5 {
            let metas = if want_ipv6 {
                let (m_a, m_aaaa) = join_dual_stack_resolution(
                    self.query_upstream_qtype(&current, QTYPE_A),
                    self.query_upstream_qtype(&current, QTYPE_AAAA),
                    |m| self.meta_has_usable_ip(m, false),
                    |m| self.meta_has_usable_ip(m, true),
                    || None,
                    || None,
                )
                .await;
                [m_a, m_aaaa]
            } else {
                [self.query_upstream_qtype(&current, QTYPE_A).await, None]
            };
            let (resolved, pos_ttl, neg_ttl, saw_nx, saw_nodata, cnames) =
                self.collect_ips_from_metas(metas, want_ipv6);
            if let Some(pt) = pos_ttl {
                agg_pos_ttl = Some(agg_pos_ttl.map_or(pt, |c| c.min(pt)));
            }
            if !resolved.is_empty() {
                return (resolved, agg_pos_ttl, neg_ttl, saw_nx, saw_nodata);
            }
            if let Some(next_cname) = cnames.into_iter().find(|c| visited.insert(c.clone())) {
                if let Some(static_ips) = self.lookup_static_hosts_filtered(&next_cname, want_ipv6)
                    && !static_ips.is_empty()
                {
                    return (static_ips, agg_pos_ttl, None, false, false);
                }
                if let Some(policy_ups) =
                    Self::matching_policy_upstreams(&self.policy_rules, &next_cname)
                {
                    let (r, p, n, nx, nd, _) = self
                        .query_slice_ips(policy_ups, &next_cname, want_ipv6)
                        .await;
                    let merged_p = match (agg_pos_ttl, p) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                    return (r, merged_p, n, nx, nd);
                }
                current = next_cname;
                continue;
            }
            return (resolved, agg_pos_ttl, neg_ttl, saw_nx, saw_nodata);
        }
        (Vec::new(), agg_pos_ttl, None, false, false)
    }

    /// Resolve a domain name to real IPv4 (and IPv6 if `dns.ipv6: true` and direct IPv6 is reachable)
    /// addresses via static `hosts`, `nameserver-policy`, or configured `nameserver` / `fallback`
    /// upstreams with TTL-aware positive and negative caching and singleflight coalescing.
    /// Never falls back to OS `lookup_host` when `nameserver`s are configured.
    pub async fn resolve_real_ips(&self, domain: &str) -> Result<Vec<IpAddr>> {
        self.resolve_real_ips_inner(domain, self.direct_ipv6_enabled())
            .await
    }

    async fn resolve_real_ips_inner(&self, domain: &str, want_ipv6: bool) -> Result<Vec<IpAddr>> {
        let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(ProxyError::Dns("cannot resolve empty domain".into()));
        }
        if let Ok(ip) = normalized.parse::<IpAddr>() {
            if self.is_fake_ip(ip) {
                return Err(ProxyError::Dns(format!(
                    "refusing to treat Fake-IP {ip} as real upstream address"
                )));
            }
            return Ok(vec![ip]);
        }
        if normalized == "localhost" {
            return if want_ipv6 {
                Ok(vec![
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                ])
            } else {
                Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
            };
        }
        if let Some(static_ips) = self.lookup_static_hosts_filtered(&normalized, want_ipv6) {
            return Ok(static_ips);
        }

        if let Some(cached) = self
            .lookup_cached_ips_paced(&self.real_ip_cache, &normalized, want_ipv6, false)
            .await
        {
            self.resolver_cache_hits.fetch_add(1, Ordering::Relaxed);
            return cached;
        }

        let mut start_epoch = self.current_cache_epoch();
        let inflight_guard = match InflightLookupGuard::acquire(
            &self.inflight_real,
            (start_epoch, normalized.clone(), want_ipv6),
        ) {
            Ok(guard) => Some(guard),
            Err(mut rx) => {
                if let Some(outcome) = wait_for_inflight_outcome(&mut rx).await
                    && self.current_cache_epoch() == start_epoch
                {
                    return outcome;
                }
                start_epoch = self.current_cache_epoch();
                if let Some(cached) =
                    Self::lookup_cached_ips(&self.real_ip_cache, &normalized, want_ipv6, false)
                {
                    return cached;
                }
                None
            }
        };

        if let Some(cached) =
            Self::lookup_cached_ips(&self.real_ip_cache, &normalized, want_ipv6, false)
        {
            if let Some(g) = inflight_guard {
                g.finish(&cached);
            }
            return cached;
        }

        let (mut resolved, min_pos_ttl, min_neg_ttl, saw_nxdomain, saw_nodata) =
            if let Some(policy_ups) =
                Self::matching_policy_upstreams(&self.policy_rules, &normalized)
            {
                let (r, p, n, nx, nd, _) = self
                    .query_slice_ips(policy_ups, &normalized, want_ipv6)
                    .await;
                (r, p, n, nx, nd)
            } else if !self.upstreams.is_empty() || !self.fallbacks.is_empty() {
                self.query_upstream_ips(&normalized, want_ipv6).await
            } else {
                (Vec::new(), None, None, false, false)
            };

        if resolved.is_empty()
            && !self.enabled
            && self.upstreams.is_empty()
            && self.fallbacks.is_empty()
            && Self::matching_policy_upstreams(&self.policy_rules, &normalized).is_none()
        {
            // Only when the DNS engine itself is explicitly disabled (`dns.enable: false`) and no
            // upstreams were provided, allow system lookup while still filtering Fake-IPs.
            if let Ok(Ok(iter)) = tokio::time::timeout(
                Duration::from_secs(2),
                tokio::net::lookup_host((normalized.as_str(), 0)),
            )
            .await
            {
                for sa in iter {
                    let ip = sa.ip();
                    if (!ip.is_ipv6() || want_ipv6)
                        && !self.is_fake_ip(ip)
                        && !resolved.contains(&ip)
                    {
                        resolved.push(ip);
                    }
                }
            }
        }

        if resolved.is_empty() {
            let is_nxdomain = saw_nxdomain && !saw_nodata;
            if saw_nxdomain || saw_nodata {
                let ttl = compute_negative_ttl_secs(min_neg_ttl, is_nxdomain);
                self.put_ip_cache_if_epoch(
                    &self.real_ip_cache,
                    start_epoch,
                    normalized.clone(),
                    CachedIpResolution::new_negative(ttl, is_nxdomain),
                );
            } else {
                if let Some(stale_ips) = Self::try_serve_stale_on_error(
                    &self.real_ip_cache,
                    &normalized,
                    want_ipv6,
                    false,
                ) {
                    self.resolver_cache_hits.fetch_add(1, Ordering::Relaxed);
                    let res = Ok(stale_ips);
                    if let Some(g) = inflight_guard {
                        g.finish(&res);
                    }
                    return res;
                }
                self.put_ip_cache_if_epoch(
                    &self.real_ip_cache,
                    start_epoch,
                    normalized.clone(),
                    CachedIpResolution::new_transient_failure(),
                );
            }
            let res = if is_nxdomain {
                Err(ProxyError::Dns(format!("DNS NXDOMAIN for '{normalized}'")))
            } else {
                Err(ProxyError::Dns(format!(
                    "DNS resolution failed for '{normalized}'"
                )))
            };
            if let Some(g) = inflight_guard {
                g.finish(&res);
            }
            return res;
        }

        if min_pos_ttl != Some(0) {
            let ttl = min_pos_ttl.unwrap_or(60);
            self.put_ip_cache_if_epoch(
                &self.real_ip_cache,
                start_epoch,
                normalized,
                CachedIpResolution::new_positive(ttl, resolved.clone()),
            );
        }
        let res = Ok(resolved);
        if let Some(g) = inflight_guard {
            g.finish(&res);
        }
        res
    }

    /// Resolve a domain name for `DIRECT` outbound dialing and `GEOIP,CN` rule matching.
    /// Honors static `hosts` and (when `direct-nameserver-follow-policy: true`, the default)
    /// `nameserver-policy` before `dns.direct-nameserver` (delegating to `resolve_real_ips` only when `direct-nameserver` is unset).
    pub async fn resolve_direct_ips(&self, domain: &str) -> Result<Vec<IpAddr>> {
        let want_ipv6 = self.direct_ipv6_enabled();
        let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(ProxyError::Dns("cannot resolve empty domain".into()));
        }
        if let Ok(ip) = normalized.parse::<IpAddr>() {
            if self.is_fake_ip(ip) {
                return Err(ProxyError::Dns(format!(
                    "refusing to treat Fake-IP {ip} as real direct address"
                )));
            }
            return Ok(vec![ip]);
        }
        if normalized == "localhost" {
            return if want_ipv6 {
                Ok(vec![
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                ])
            } else {
                Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
            };
        }
        if let Some(static_ips) = self.lookup_static_hosts_filtered(&normalized, want_ipv6) {
            return Ok(static_ips);
        }
        if self.direct_upstreams.is_empty()
            || (self.direct_nameserver_follow_policy
                && Self::matching_policy_upstreams(&self.policy_rules, &normalized).is_some())
        {
            return self.resolve_real_ips_inner(domain, want_ipv6).await;
        }

        if let Some(cached) = self
            .lookup_cached_ips_paced(&self.direct_ip_cache, &normalized, want_ipv6, false)
            .await
        {
            self.resolver_cache_hits.fetch_add(1, Ordering::Relaxed);
            return cached;
        }

        let mut start_epoch = self.current_cache_epoch();
        let inflight_guard = match InflightLookupGuard::acquire(
            &self.inflight_direct,
            (start_epoch, normalized.clone(), want_ipv6),
        ) {
            Ok(guard) => Some(guard),
            Err(mut rx) => {
                if let Some(outcome) = wait_for_inflight_outcome(&mut rx).await
                    && self.current_cache_epoch() == start_epoch
                {
                    return outcome;
                }
                start_epoch = self.current_cache_epoch();
                if let Some(cached) =
                    Self::lookup_cached_ips(&self.direct_ip_cache, &normalized, want_ipv6, false)
                {
                    return cached;
                }
                None
            }
        };

        if let Some(cached) =
            Self::lookup_cached_ips(&self.direct_ip_cache, &normalized, want_ipv6, false)
        {
            if let Some(g) = inflight_guard {
                g.finish(&cached);
            }
            return cached;
        }

        let (resolved, min_pos_ttl, min_neg_ttl, saw_nxdomain, saw_nodata, err_detail) = self
            .query_slice_ips(&self.direct_upstreams, &normalized, want_ipv6)
            .await;

        if !resolved.is_empty() {
            if min_pos_ttl != Some(0) {
                let ttl = min_pos_ttl.unwrap_or(60);
                self.put_ip_cache_if_epoch(
                    &self.direct_ip_cache,
                    start_epoch,
                    normalized,
                    CachedIpResolution::new_positive(ttl, resolved.clone()),
                );
            }
            let res = Ok(resolved);
            if let Some(g) = inflight_guard {
                g.finish(&res);
            }
            return res;
        }

        if saw_nxdomain || saw_nodata {
            let is_nxdomain = saw_nxdomain && !saw_nodata;
            let neg_ttl_secs = compute_negative_ttl_secs(min_neg_ttl, is_nxdomain);
            self.put_ip_cache_if_epoch(
                &self.direct_ip_cache,
                start_epoch,
                normalized.clone(),
                CachedIpResolution::new_negative(neg_ttl_secs, is_nxdomain),
            );
            let res = Err(ProxyError::Dns(if is_nxdomain {
                format!("DNS NXDOMAIN for '{normalized}'")
            } else {
                format!("DNS resolution failed for '{normalized}'")
            }));
            if let Some(g) = inflight_guard {
                g.finish(&res);
            }
            return res;
        }

        if let Some(stale_ips) =
            Self::try_serve_stale_on_error(&self.direct_ip_cache, &normalized, want_ipv6, false)
        {
            self.resolver_cache_hits.fetch_add(1, Ordering::Relaxed);
            let res = Ok(stale_ips);
            if let Some(g) = inflight_guard {
                g.finish(&res);
            }
            return res;
        }

        if !err_detail
            .as_deref()
            .is_some_and(|d| d.contains("HTTP status 429"))
        {
            self.put_ip_cache_if_epoch(
                &self.direct_ip_cache,
                start_epoch,
                normalized.clone(),
                CachedIpResolution::new_transient_failure(),
            );
        }
        let suffix = err_detail.map_or_else(String::new, |d| format!(" ({d})"));
        let res = Err(ProxyError::Dns(format!(
            "direct-nameserver DNS resolution failed for '{normalized}'{suffix}"
        )));
        if let Some(g) = inflight_guard {
            g.finish(&res);
        }
        res
    }

    /// Resolve a domain-based proxy node server hostname (`server: hk01.example.com`)
    /// honoring Clash Meta / Mihomo split-horizon DNS hierarchy:
    /// 1. Static `hosts` (when `use-hosts: true`)
    /// 2. `proxy-server-nameserver-policy`
    /// 3. `proxy-server-nameserver`
    /// 4. `nameserver-policy`
    /// 5. `nameserver` / `fallback` & `direct-nameserver`
    /// 6. `default-nameserver` -> OS fallback (while strictly rejecting Fake-IPs)
    pub async fn resolve_proxy_server_ips(&self, host: &str) -> Result<Vec<IpAddr>> {
        self.resolve_proxy_server_ips_inner(host, false).await
    }

    async fn resolve_proxy_server_ips_inner(
        &self,
        host: &str,
        force_refresh: bool,
    ) -> Result<Vec<IpAddr>> {
        let want_ipv6 = self.direct_ipv6_enabled();
        let clean = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if clean.is_empty() {
            return Err(ProxyError::Dns("proxy server host cannot be empty".into()));
        }
        if let Ok(ip) = clean.parse::<IpAddr>() {
            if self.is_fake_ip(ip) {
                return Err(ProxyError::Dns(format!(
                    "proxy server address {ip} falls inside Fake-IP range {}",
                    self.net
                )));
            }
            return Ok(vec![ip]);
        }
        if clean == "localhost" {
            return Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        }
        if let Some(static_ips) = self.lookup_static_hosts_for_endpoint(&clean, want_ipv6) {
            return Ok(static_ips);
        }

        if !force_refresh
            && let Some(cached) = self
                .lookup_cached_ips_paced(&self.proxy_ip_cache, &clean, want_ipv6, true)
                .await
        {
            self.resolver_cache_hits.fetch_add(1, Ordering::Relaxed);
            return cached;
        }

        let mut start_epoch = self.current_cache_epoch();
        let inflight_guard = match InflightLookupGuard::acquire(
            &self.inflight_proxy,
            (start_epoch, clean.clone(), want_ipv6),
        ) {
            Ok(guard) => Some(guard),
            Err(mut rx) => {
                if let Some(outcome) = wait_for_inflight_outcome(&mut rx).await
                    && self.current_cache_epoch() == start_epoch
                {
                    return outcome;
                }
                start_epoch = self.current_cache_epoch();
                if !force_refresh
                    && let Some(cached) =
                        Self::lookup_cached_ips(&self.proxy_ip_cache, &clean, want_ipv6, true)
                {
                    return cached;
                }
                None
            }
        };

        if !force_refresh
            && let Some(cached) =
                Self::lookup_cached_ips(&self.proxy_ip_cache, &clean, want_ipv6, true)
        {
            if let Some(g) = inflight_guard {
                g.finish(&cached);
            }
            return cached;
        }

        let res = async {
            let cache_and_return =
                |ips: Vec<IpAddr>, ttl_opt: Option<u64>| -> Result<Vec<IpAddr>> {
                    if ttl_opt != Some(0) {
                        let ttl = ttl_opt.unwrap_or(60);
                        self.put_ip_cache_if_epoch(
                            &self.proxy_ip_cache,
                            start_epoch,
                            clean.clone(),
                            CachedIpResolution::new_positive(ttl, ips.clone()),
                        );
                    }
                    Ok(ips)
                };

            // 1. Dedicated `proxy-server-nameserver-policy`
            if let Some(ps_pol) = Self::matching_policy_upstreams(&self.proxy_policy_rules, &clean)
            {
                let (ips, pos_ttl, neg_ttl, saw_nx, saw_nodata, err_detail) =
                    self.query_slice_ips(ps_pol, &clean, want_ipv6).await;
                if !ips.is_empty() {
                    return cache_and_return(ips, pos_ttl);
                }
                if saw_nx || saw_nodata {
                    let is_nx = saw_nx && !saw_nodata;
                    let ttl = compute_negative_ttl_secs(neg_ttl, is_nx);
                    self.put_ip_cache_if_epoch(
                        &self.proxy_ip_cache,
                        start_epoch,
                        clean.clone(),
                        CachedIpResolution::new_negative(ttl, is_nx),
                    );
                } else {
                    if self.current_cache_epoch() == start_epoch
                        && let Some(stale_ips) = Self::try_serve_stale_on_error(
                            &self.proxy_ip_cache,
                            &clean,
                            want_ipv6,
                            true,
                        )
                    {
                        self.resolver_cache_hits.fetch_add(1, Ordering::Relaxed);
                        return Ok(stale_ips);
                    }
                    self.put_ip_cache_if_epoch(
                        &self.proxy_ip_cache,
                        start_epoch,
                        clean.clone(),
                        CachedIpResolution::new_transient_failure(),
                    );
                }
                let suffix = err_detail.map_or_else(String::new, |d| format!(" ({d})"));
                return Err(ProxyError::Dns(format!(
                    "proxy-server-nameserver-policy DNS resolution failed for '{clean}'{suffix}"
                )));
            }

            // 2. Dedicated `proxy-server-nameserver`
            if !self.proxy_upstreams.is_empty() {
                let (ips, pos_ttl, neg_ttl, saw_nx, saw_nodata, err_detail) = self
                    .query_slice_ips(&self.proxy_upstreams, &clean, want_ipv6)
                    .await;
                if !ips.is_empty() {
                    return cache_and_return(ips, pos_ttl);
                }
                if saw_nx || saw_nodata {
                    let is_nx = saw_nx && !saw_nodata;
                    let ttl = compute_negative_ttl_secs(neg_ttl, is_nx);
                    self.put_ip_cache_if_epoch(
                        &self.proxy_ip_cache,
                        start_epoch,
                        clean.clone(),
                        CachedIpResolution::new_negative(ttl, is_nx),
                    );
                } else {
                    if self.current_cache_epoch() == start_epoch
                        && let Some(stale_ips) = Self::try_serve_stale_on_error(
                            &self.proxy_ip_cache,
                            &clean,
                            want_ipv6,
                            true,
                        )
                    {
                        self.resolver_cache_hits.fetch_add(1, Ordering::Relaxed);
                        return Ok(stale_ips);
                    }
                    self.put_ip_cache_if_epoch(
                        &self.proxy_ip_cache,
                        start_epoch,
                        clean.clone(),
                        CachedIpResolution::new_transient_failure(),
                    );
                }
                let suffix = err_detail.map_or_else(String::new, |d| format!(" ({d})"));
                return Err(ProxyError::Dns(format!(
                    "proxy-server-nameserver DNS resolution failed for '{clean}'{suffix}"
                )));
            }

            // 3. Domain-scoped `nameserver-policy` (used by subscriptions with self-hosted DoH/DoT!)
            if let Some(pol) = Self::matching_policy_upstreams(&self.policy_rules, &clean) {
                let (ips, pos_ttl, neg_ttl, saw_nx, saw_nodata, err_detail) =
                    self.query_slice_ips(pol, &clean, want_ipv6).await;
                if !ips.is_empty() {
                    return cache_and_return(ips, pos_ttl);
                }
                if saw_nx || saw_nodata {
                    let is_nx = saw_nx && !saw_nodata;
                    let ttl = compute_negative_ttl_secs(neg_ttl, is_nx);
                    self.put_ip_cache_if_epoch(
                        &self.proxy_ip_cache,
                        start_epoch,
                        clean.clone(),
                        CachedIpResolution::new_negative(ttl, is_nx),
                    );
                } else {
                    if self.current_cache_epoch() == start_epoch
                        && let Some(stale_ips) = Self::try_serve_stale_on_error(
                            &self.proxy_ip_cache,
                            &clean,
                            want_ipv6,
                            true,
                        )
                    {
                        self.resolver_cache_hits.fetch_add(1, Ordering::Relaxed);
                        return Ok(stale_ips);
                    }
                    self.put_ip_cache_if_epoch(
                        &self.proxy_ip_cache,
                        start_epoch,
                        clean.clone(),
                        CachedIpResolution::new_transient_failure(),
                    );
                }
                let suffix = err_detail.map_or_else(String::new, |d| format!(" ({d})"));
                return Err(ProxyError::Dns(format!(
                    "nameserver-policy DNS resolution failed for proxy server{suffix}"
                )));
            }

            // 4. Configured `nameserver` / `fallback` & `direct-nameserver`
            if let Ok(ips) = self.resolve_real_ips_inner(&clean, want_ipv6).await
                && !ips.is_empty()
            {
                return cache_and_return(ips, Some(60));
            }
            if !self.direct_upstreams.is_empty()
                && let Ok(ips) = self.resolve_direct_ips(&clean).await
                && !ips.is_empty()
            {
                return cache_and_return(ips, Some(60));
            }

            // 5. Literal-IP `default-nameserver` bootstrap & OS fallback bypassing Fake-IP
            if let Ok(ips) = self
                .resolve_bootstrap_host(&DnsEndpointHost::Domain(clean.clone()))
                .await
                && !ips.is_empty()
            {
                return cache_and_return(ips, Some(60));
            }

            let addrs = crate::router::geodata::resolve_host_bypassing_fake_ip(&clean, 0).await?;
            let mut ips: Vec<IpAddr> = addrs
                .iter()
                .map(|sa| sa.ip())
                .filter(|ip| (!ip.is_ipv6() || want_ipv6) && !self.is_fake_ip(*ip))
                .collect();
            if ips.is_empty() {
                ips = addrs
                    .into_iter()
                    .map(|sa| sa.ip())
                    .filter(|ip| !self.is_fake_ip(*ip))
                    .collect();
            }
            if ips.is_empty() {
                return Err(ProxyError::Dns(
                    "unable to resolve real IP for proxy server".into(),
                ));
            }
            cache_and_return(ips, Some(60))
        }
        .await;

        let res = match res {
            Ok(ips) => Ok(ips),
            Err(e) => {
                let authoritative_neg = matches!(
                    self.proxy_ip_cache.lock().peek(&clean),
                    Some(CachedIpResolution::Negative { .. })
                );
                if !authoritative_neg
                    && self.current_cache_epoch() == start_epoch
                    && let Some(stale_ips) = Self::try_serve_stale_on_error(
                        &self.proxy_ip_cache,
                        &clean,
                        want_ipv6,
                        true,
                    )
                {
                    self.resolver_cache_hits.fetch_add(1, Ordering::Relaxed);
                    Ok(stale_ips)
                } else {
                    Err(e)
                }
            }
        };

        if let Some(g) = inflight_guard {
            g.finish(&res);
        }
        res
    }

    pub fn entries_snapshot(&self) -> Vec<FakeIpEntry> {
        self.pool.lock().snapshot()
    }

    pub fn entry_count(&self) -> usize {
        self.pool.lock().ip_to_domain.len()
    }

    /// Persist up to `2048` MRU Fake-IP <-> domain mappings atomically via a unique sibling `.tmp.<pid>.<seq>` file.
    pub fn save_to_path(&self, path: &std::path::Path) -> std::io::Result<usize> {
        static SAVE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let _save_guard = self.save_lock.lock();
        let (rev, mut entries) = {
            let guard = self.pool.lock();
            (
                self.dirty_revision.load(Ordering::Acquire),
                guard.snapshot(),
            )
        };
        entries.truncate(MAX_PERSISTED_FAKE_IP_ENTRIES);
        let saved_count = entries.len();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let payload = PersistedFakeIpState {
            version: 1,
            fake_ip_range: self.net.to_string(),
            saved_at_epoch_ms: current_epoch_ms(),
            entries,
        };
        let encoded = serde_json::to_vec(&payload).map_err(std::io::Error::other)?;
        let seq = SAVE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
        let tmp_path = std::path::PathBuf::from(tmp_os);
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            if let Err(err) = f.write_all(&encoded) {
                drop(f);
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err);
            }
        }
        #[cfg(not(unix))]
        {
            if let Err(err) = std::fs::write(&tmp_path, &encoded) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err);
            }
        }
        if let Err(err) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
        self.persisted_revision.fetch_max(rev, Ordering::AcqRel);
        Ok(saved_count)
    }

    /// Restore persisted Fake-IP <-> domain mappings from `path`, preserving MRU order and
    /// skipping missing/corrupt files, disjoint `fake-ip-range` CIDRs, entries older than 7 days,
    /// out-of-range IPs, or bypassed domains.
    pub fn load_from_path(&self, path: &std::path::Path) -> usize {
        let Ok(raw) = std::fs::read(path) else {
            return 0;
        };
        let Ok(parsed) = serde_json::from_slice::<PersistedFakeIpState>(&raw) else {
            return 0;
        };
        if parsed.version != 1 {
            return 0;
        }
        let Ok(persisted_net) = parsed.fake_ip_range.parse::<Ipv4Net>().map(|n| n.trunc()) else {
            return 0;
        };
        if !crate::config::ipv4_nets_overlap(persisted_net, self.net) {
            return 0;
        }
        let now_ms = current_epoch_ms();
        if now_ms > parsed.saved_at_epoch_ms
            && (now_ms - parsed.saved_at_epoch_ms) > MAX_FAKE_IP_PERSIST_AGE_MS
        {
            return 0;
        }
        let mut loaded = 0usize;
        {
            let mut guard = self.pool.lock();
            for entry in parsed.entries.into_iter().rev() {
                if let Ok(v4) = entry.ip.parse::<Ipv4Addr>()
                    && !self.should_bypass_fake_ip(&entry.domain)
                    && guard.insert_preserved(v4, &entry.domain, self.net)
                {
                    loaded += 1;
                }
            }
            let rev = self.dirty_revision.load(Ordering::Acquire);
            self.persisted_revision.fetch_max(rev, Ordering::AcqRel);
        }
        loaded
    }

    pub fn total_queries(&self) -> u64 {
        self.total_queries.load(Ordering::Relaxed)
    }

    pub fn telemetry_snapshot(&self) -> DnsTelemetrySnapshot {
        let up_q = self.upstream_queries.load(Ordering::Relaxed);
        let up_err = self.upstream_errors.load(Ordering::Relaxed);
        let up_ok = up_q.saturating_sub(up_err);
        let total_ms = self.upstream_total_ms.load(Ordering::Relaxed);
        let avg_ms = total_ms.checked_div(up_ok).unwrap_or(0);
        DnsTelemetrySnapshot {
            total_queries: self.total_queries.load(Ordering::Relaxed),
            fake_ip_hits: self.fake_ip_hits.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            resolver_cache_hits: self.resolver_cache_hits.load(Ordering::Relaxed),
            suppressed_queries: self.suppressed_queries.load(Ordering::Relaxed),
            nxdomain_hits: self.nxdomain_hits.load(Ordering::Relaxed),
            upstream_queries: up_q,
            upstream_errors: up_err,
            upstream_avg_ms: avg_ms,
            upstream_max_ms: self.upstream_max_ms.load(Ordering::Relaxed),
            active_fake_ip_entries: self.entry_count(),
        }
    }

    fn has_cached_nxdomain(&self, normalized: &str) -> bool {
        let now = Instant::now();
        let now_wall = current_epoch_ms();
        let in_direct = matches!(
            self.direct_ip_cache.lock().peek(normalized),
            Some(CachedIpResolution::Negative {
                expires_at,
                expires_wall_ms,
                nxdomain: true,
            }) if *expires_at > now && *expires_wall_ms > now_wall
        );
        if in_direct {
            return true;
        }
        matches!(
            self.real_ip_cache.lock().peek(normalized),
            Some(CachedIpResolution::Negative {
                expires_at,
                expires_wall_ms,
                nxdomain: true,
            }) if *expires_at > now && *expires_wall_ms > now_wall
        )
    }

    /// Returns `true` when `direct_ip_cache` (populated only for domains already routed to `DIRECT`)
    /// holds an unexpired `NODATA` entry or an IPv6-only entry with zero IPv4 addresses.
    /// Deliberately never inspects `real_ip_cache` so poisoned empty `A` responses on `nameserver`
    /// cannot suppress Fake-IP synthesis for proxied domains.
    fn has_cached_direct_nodata(&self, normalized: &str) -> bool {
        let now = Instant::now();
        let now_wall = current_epoch_ms();
        match self.direct_ip_cache.lock().peek(normalized) {
            Some(CachedIpResolution::Negative {
                expires_at,
                expires_wall_ms,
                nxdomain: false,
            }) => *expires_at > now && *expires_wall_ms > now_wall,
            Some(CachedIpResolution::Positive {
                expires_at,
                expires_wall_ms,
                ips,
                ..
            }) => {
                *expires_at > now && *expires_wall_ms > now_wall && !ips.iter().any(IpAddr::is_ipv4)
            }
            _ => false,
        }
    }

    /// Process a raw RFC 1035 DNS request packet, returning the encoded DNS response packet.
    pub async fn handle_dns_packet(&self, raw_query: &[u8]) -> Result<Vec<u8>> {
        self.total_queries.fetch_add(1, Ordering::Relaxed);
        let query = DnsQueryPacket::parse(raw_query)?;
        let domain = query.question.name.as_str();
        let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();

        // Built-in RFC 6761 localhost resolution (`localhost` and `*.localhost`)
        if normalized == "localhost" || normalized.ends_with(".localhost") {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            return match query.question.qtype {
                QTYPE_A => Ok(query.build_response(
                    raw_query,
                    0,
                    60,
                    &[DnsAnswerData::A(Ipv4Addr::LOCALHOST)],
                )),
                QTYPE_AAAA if self.ipv6 => Ok(query.build_response(
                    raw_query,
                    0,
                    60,
                    &[DnsAnswerData::Aaaa(Ipv6Addr::LOCALHOST)],
                )),
                _ => Ok(query.build_response(raw_query, 0, 60, &[])),
            };
        }

        // Built-in RFC 6761 `.invalid` and malformed literal SDK hostnames (`"null"`, `"undefined"`):
        // return instant local NXDOMAIN (RCODE=3) without allocating Fake-IP or leaking upstream.
        if normalized.is_empty()
            || normalized == "invalid"
            || normalized.ends_with(".invalid")
            || normalized == "null"
            || normalized == "undefined"
        {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            self.nxdomain_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(query.build_response(raw_query, 3, 60, &[]));
        }

        // Enforce `dns.ipv6: false` across ALL modes so IPv6/HTTPS-hint queries never leak or stall Happy-Eyeballs
        if !self.ipv6 && matches!(query.question.qtype, QTYPE_AAAA | QTYPE_SVCB | QTYPE_HTTPS) {
            self.suppressed_queries.fetch_add(1, Ordering::Relaxed);
            return Ok(query.build_response(raw_query, 0, 5, &[]));
        }

        // Static `hosts` lookup takes precedence before Fake-IP allocation (matching Clash Meta / Mihomo)
        if let Some(static_ips) = self.lookup_static_hosts_raw(&normalized) {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            return match query.question.qtype {
                QTYPE_A => {
                    let answers: Vec<DnsAnswerData> = static_ips
                        .iter()
                        .filter_map(|ip| match ip {
                            IpAddr::V4(v4) if !self.is_fake_ip(*ip) => Some(DnsAnswerData::A(*v4)),
                            _ => None,
                        })
                        .collect();
                    Ok(query.build_response(raw_query, 0, 60, &answers))
                }
                QTYPE_AAAA => {
                    let answers: Vec<DnsAnswerData> = static_ips
                        .iter()
                        .filter_map(|ip| match ip {
                            IpAddr::V6(v6) if self.ipv6 && !self.is_fake_ip(*ip) => {
                                Some(DnsAnswerData::Aaaa(*v6))
                            }
                            _ => None,
                        })
                        .collect();
                    Ok(query.build_response(raw_query, 0, 60, &answers))
                }
                _ => Ok(query.build_response(raw_query, 0, 60, &[])),
            };
        }

        if self.enabled
            && self.fake_ip_mode
            && query.question.qtype == QTYPE_PTR
            && let Some(v4) = parse_in_addr_arpa_v4(&normalized)
            && self.is_fake_ip(IpAddr::V4(v4))
        {
            if let Some(host) = self.lookup_domain(IpAddr::V4(v4)) {
                self.fake_ip_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(query.build_ptr_response(raw_query, 1, &host));
            }
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            self.nxdomain_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(query.build_response(raw_query, 3, 1, &[]));
        }

        let bypass_fake =
            !self.enabled || !self.fake_ip_mode || self.should_bypass_fake_ip(&normalized);
        if !bypass_fake {
            match query.question.qtype {
                QTYPE_A | QTYPE_AAAA | QTYPE_SVCB | QTYPE_HTTPS
                    if self.has_cached_nxdomain(&normalized) =>
                {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    self.nxdomain_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(query.build_response(raw_query, 3, 5, &[]));
                }
                QTYPE_A
                    if !self.direct_ipv6_enabled()
                        && self.has_cached_direct_nodata(&normalized) =>
                {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(query.build_response(raw_query, 0, 5, &[]));
                }
                QTYPE_A => {
                    self.fake_ip_hits.fetch_add(1, Ordering::Relaxed);
                    let fake_ip = self.assign_fake_ip(&normalized);
                    return Ok(query.build_response(
                        raw_query,
                        0,
                        1, // 1s TTL prevents stale OS DNS cache across restarts
                        &[DnsAnswerData::A(fake_ip)],
                    ));
                }
                QTYPE_AAAA | QTYPE_SVCB | QTYPE_HTTPS => {
                    self.fake_ip_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(query.build_response(raw_query, 0, 1, &[]));
                }
                _ => {}
            }
        } else if matches!(query.question.qtype, QTYPE_AAAA | QTYPE_SVCB | QTYPE_HTTPS)
            && !crate::platform::socket_protect::is_direct_ipv6_reachable()
        {
            // Suppress real-IP AAAA and HTTPS/SVCB (`ipv6hint`) queries when direct physical IPv6
            // egress is unreachable so apps never receive unreachable global IPv6 hints or stall.
            self.suppressed_queries.fetch_add(1, Ordering::Relaxed);
            return Ok(query.build_response(raw_query, 0, 5, &[]));
        }

        // Check TTL-aware wire packet cache (`redir-host` / `normal` / bypassed domains)
        let cache_key = (
            normalized.clone(),
            query.question.qtype,
            query.question.qclass,
        );
        let now = Instant::now();
        let now_wall = current_epoch_ms();
        if let Some(cached) = self.packet_cache.lock().get(&cache_key).cloned()
            && now < cached.expires_at
            && now_wall < cached.expires_wall_ms
            && cached.wire.len() >= 12
        {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            let mono_secs = now.saturating_duration_since(cached.inserted_at).as_secs();
            let wall_secs = now_wall.saturating_sub(cached.inserted_wall_ms) / 1_000;
            let elapsed_secs = mono_secs.max(wall_secs).min(u32::MAX as u64) as u32;
            return Ok(patch_cached_dns_wire_response(
                &cached.wire,
                raw_query,
                &query,
                elapsed_secs,
            ));
        }

        let start_epoch = self.current_cache_epoch();
        let upstream_res = if let Some(pol_ups) =
            Self::matching_policy_upstreams(&self.policy_rules, &normalized)
        {
            self.exchange_with_upstream_slice(pol_ups, raw_query).await
        } else {
            self.exchange_with_upstreams(raw_query).await
        };

        if let Ok(resp) = upstream_res {
            if let Ok(meta) = extract_dns_response_meta(&resp)
                && !meta.truncated
            {
                if meta.rcode == 0 && meta.ancount > 0 {
                    if meta.min_ttl != Some(0) {
                        let ttl = u64::from(meta.min_ttl.unwrap_or(60))
                            .clamp(MIN_POSITIVE_TTL_SECS, MAX_POSITIVE_TTL_SECS);
                        self.put_packet_cache_if_epoch(
                            start_epoch,
                            cache_key,
                            CachedWirePacket::new(ttl, resp.clone()),
                        );
                    }
                } else if meta.rcode == 3 || (meta.rcode == 0 && meta.ancount == 0) {
                    if meta.min_ttl != Some(0) {
                        let ttl =
                            compute_negative_ttl_secs(meta.min_ttl.map(u64::from), meta.rcode == 3);
                        self.put_packet_cache_if_epoch(
                            start_epoch,
                            cache_key,
                            CachedWirePacket::new(ttl, resp.clone()),
                        );
                    }
                } else if meta.rcode == 2 || meta.rcode == 5 {
                    self.put_packet_cache_if_epoch(
                        start_epoch,
                        cache_key,
                        CachedWirePacket::new(SERVFAIL_NEGATIVE_TTL_SECS, resp.clone()),
                    );
                }
            }
            return Ok(resp);
        }

        // Return SERVFAIL (2) if no upstream responded, caching briefly to suppress retry storms
        // ONLY if `cache_epoch` did not advance during the failed upstream attempt.
        let servfail_resp = query.build_response(raw_query, 2, 0, &[]);
        self.put_packet_cache_if_epoch(
            start_epoch,
            cache_key,
            CachedWirePacket::new(SERVFAIL_NEGATIVE_TTL_SECS, servfail_resp.clone()),
        );
        Ok(servfail_resp)
    }

    /// High-level helper for `/dns/query?name=...&type=...` API endpoint.
    pub async fn query_records(&self, domain: &str, qtype: u16) -> Result<Vec<String>> {
        let tx_id: u16 = rand::random();
        let pkt = build_dns_query(tx_id, domain, qtype);
        let resp = self.handle_dns_packet(&pkt).await?;
        let answers = extract_ip_answers(&resp)?;
        Ok(answers
            .into_iter()
            .map(|a| match a {
                DnsAnswerData::A(v4) => v4.to_string(),
                DnsAnswerData::Aaaa(v6) => v6.to_string(),
                DnsAnswerData::Txt(t) => t,
            })
            .collect())
    }

    /// Query upstream DNS for RFC 9460 `HTTPS` (TYPE 65) records and extract `ECHConfigList`
    /// values (`SvcParamKey = 5`). Bypasses Fake-IP and `dns.ipv6: false` suppression because
    /// ECH bootstrapping is an internal transport query rather than a client AAAA/`ipv6hint` lookup.
    pub async fn query_https_ech_configs(
        &self,
        domain: &str,
    ) -> Result<(Vec<Vec<u8>>, Option<u32>)> {
        let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let tx_id: u16 = rand::random();
        let pkt = build_dns_query(tx_id, &normalized, QTYPE_HTTPS);
        let resp = if let Some(pol_ups) =
            Self::matching_policy_upstreams(&self.policy_rules, &normalized)
        {
            self.exchange_with_upstream_slice(pol_ups, &pkt).await?
        } else {
            self.exchange_with_upstreams(&pkt).await?
        };
        crate::dns::wire::parse_https_ech_configs(&resp)
    }

    /// Spawn a local UDP DNS server listening on `listen_addr` with bounded concurrency.
    pub async fn spawn_udp_server(
        self: Arc<Self>,
        listen_addr: &str,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(SocketAddr, JoinHandle<()>)> {
        let sock = Arc::new(
            UdpSocket::bind(listen_addr)
                .await
                .map_err(|e| ProxyError::Dns(format!("bind DNS UDP {listen_addr} failed: {e}")))?,
        );
        let local_addr = sock.local_addr()?;
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_UDP_TASKS));

        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    recv_res = sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = recv_res else {
                            continue;
                        };
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            continue;
                        };
                        let req = buf[..n].to_vec();
                        let engine = Arc::clone(&self);
                        let sock_clone = Arc::clone(&sock);
                        tokio::spawn(async move {
                            let _permit = permit;
                            let max_udp = crate::dns::wire::extract_edns0_udp_payload_size(&req);
                            if let Ok(resp) = engine.handle_dns_packet(&req).await {
                                let wire_out = if resp.len() > max_udp {
                                    if let Ok(qp) = crate::dns::wire::DnsQueryPacket::parse(&req) {
                                        crate::dns::wire::build_truncated_dns_header(&req, &qp)
                                    } else if resp.len() >= 12 {
                                        let mut hdr = resp[..12].to_vec();
                                        hdr[2] |= 0x82; // QR=1, TC=1
                                        hdr[4..12].fill(0);
                                        hdr
                                    } else {
                                        resp
                                    }
                                } else {
                                    resp
                                };
                                let _ = sock_clone.send_to(&wire_out, peer).await;
                            }
                        });
                    }
                }
            }
        });

        Ok((local_addr, handle))
    }

    /// Spawn a local RFC 1035 TCP DNS server (2-byte length-prefixed messages) on `listen_addr`.
    pub async fn spawn_tcp_server(
        self: Arc<Self>,
        listen_addr: &str,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(SocketAddr, JoinHandle<()>)> {
        let listener = TcpListener::bind(listen_addr)
            .await
            .map_err(|e| ProxyError::Dns(format!("bind DNS TCP {listen_addr} failed: {e}")))?;
        let local_addr = listener.local_addr()?;
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_TCP_CONNS));

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            continue;
                        };
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            continue;
                        };
                        let engine = Arc::clone(&self);
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = handle_local_tcp_dns_conn(engine, stream).await;
                        });
                    }
                }
            }
        });

        Ok((local_addr, handle))
    }
}

async fn handle_local_tcp_dns_conn(
    engine: Arc<FakeIpDnsEngine>,
    mut stream: TcpStream,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    for _ in 0..32 {
        let len = match tokio::time::timeout(Duration::from_secs(5), stream.read_u16()).await {
            Ok(Ok(l)) if (12..=8192).contains(&l) => l as usize,
            _ => break,
        };
        let mut req = vec![0u8; len];
        if !matches!(
            tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut req)).await,
            Ok(Ok(_))
        ) {
            break;
        }
        let resp = engine.handle_dns_packet(&req).await?;
        if resp.len() > u16::MAX as usize {
            break;
        }
        let mut out = BytesMut::with_capacity(2 + resp.len());
        out.put_u16(resp.len() as u16);
        out.put_slice(&resp);
        if !matches!(
            tokio::time::timeout(Duration::from_secs(5), stream.write_all(&out)).await,
            Ok(Ok(_))
        ) {
            break;
        }
    }
    Ok(())
}

fn parse_in_addr_arpa_v4(normalized: &str) -> Option<Ipv4Addr> {
    let prefix = normalized.strip_suffix(".in-addr.arpa")?;
    let mut octets = [0u8; 4];
    let mut parts = prefix.split('.');
    for slot in octets.iter_mut().rev() {
        let part = parts.next()?;
        *slot = part.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::from(octets))
}

#[cfg(test)]
#[path = "fake_ip_tests.rs"]
mod tests;
