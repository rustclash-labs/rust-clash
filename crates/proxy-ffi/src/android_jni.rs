#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet, VecDeque},
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, LazyLock, Once,
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[cfg(unix)]
use jni::signature::Primitive;
use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JByteArray, JClass, JMethodID, JObject, JString},
    signature::ReturnType,
    sys::{JNI_FALSE, JNI_TRUE, jboolean, jint, jlong, jstring, jvalue},
};
use parking_lot::Mutex;
use proxy_core::{
    api::{parse_explain_target, read_process_rss_bytes, read_process_total_vmrss_bytes},
    config::{
        ClashConfig, CompatibilityReport, ProxyGroupConfig, ProxyGroupType, ProxyNodeConfig,
        REDACTED_SECRET, RuleSanitizationReport, RunMode, default_smart_cn_direct_nameservers,
        uri::redact_sensitive_text,
    },
    dns::{FakeIpDnsEngine, PositiveDnsCacheSeed},
    engine::{NetworkChangeReport, PreconnectPolicy, ProxyEngine, build_outbounds_with_dns},
    platform::{
        keystore::{VaultMasterKeyWrapper, register_vault_master_key_wrapper},
        socket_protect::{clear_global_socket_protector, set_global_socket_protector},
    },
    profile::{
        CreateProfileSpec, ImportInputKind, NodeMutationReport, PreparedYamlUpdate, ProfileManager,
        ProfileMetadata, ProfilesSnapshot, RoutingPresetChoice, RulePreset, classify_import_input,
        classify_rule_preset, default_selected_groups_for_config, extract_clash_deeplink_name,
        import_unified_transactional, primary_proxy_group_for_config,
        validate_profile_config_with_context,
    },
    router::{EffectiveOutboundSummary, Router, geodata::GeoDataManager},
};

use crate::fd_bridge::CallbackSocketProtector;
#[cfg(unix)]
use crate::fd_bridge::UnixPacketFdBridge;

static INIT_LOG: Once = Once::new();
static OFFLINE_DELAY_CACHE: LazyLock<Mutex<HashMap<String, u64>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

struct CachedOfflineRouter {
    state_dir: Option<PathBuf>,
    config_fp: u64,
    dns_fp: u64,
    geodata_status: proxy_core::router::geodata::GeoDataStatus,
    router: Option<Arc<Router>>,
    runtime: Option<Arc<tokio::runtime::Runtime>>,
}

impl Drop for CachedOfflineRouter {
    fn drop(&mut self) {
        if let Some(r) = self.router.take() {
            r.set_low_power_mode(true);
            drop(r);
        }
        if let Some(rt_arc) = self.runtime.take()
            && let Ok(rt) = Arc::try_unwrap(rt_arc)
        {
            rt.shutdown_timeout(Duration::from_millis(150));
        }
    }
}

static OFFLINE_ROUTER_CACHE: LazyLock<Mutex<Option<CachedOfflineRouter>>> =
    LazyLock::new(|| Mutex::new(None));

type CachedExitIpEntry = (String, Instant, serde_json::Value);
static ANDROID_EXIT_IP_CACHE: LazyLock<Mutex<Option<CachedExitIpEntry>>> =
    LazyLock::new(|| Mutex::new(None));

fn clear_android_exit_ip_cache() {
    *ANDROID_EXIT_IP_CACHE.lock() = None;
}

fn clear_offline_router_cache() {
    let prev = OFFLINE_ROUTER_CACHE.lock().take();
    drop(prev);
}

fn ensure_tracing_initialized() {
    INIT_LOG.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .without_time()
            .try_init();
    });
}

/// Reference-counted owner for the active Android Tokio runtime.
///
/// Holding `Arc<ManagedRuntime>` across every JNI `block_on(...)` call prevents
/// `stop_android_vpn_core()` from tearing down the Tokio timer/I/O driver while a
/// concurrent JNI thread is blocked inside a future, while still guaranteeing bounded
/// `300ms` runtime shutdown once the last holder drops.
///
/// CRITICAL INVARIANT: Never move an `Arc<ManagedRuntime>` into a `handle.spawn(...)`
/// task — dropping a Tokio `Runtime` on one of its own worker threads panics.
struct ManagedRuntime(Option<tokio::runtime::Runtime>);

impl ManagedRuntime {
    fn new(rt: tokio::runtime::Runtime) -> Self {
        Self(Some(rt))
    }

    fn handle(&self) -> &tokio::runtime::Handle {
        self.0.as_ref().expect("ManagedRuntime dropped").handle()
    }

    fn block_on<F: std::future::Future>(&self, fut: F) -> F::Output {
        self.0
            .as_ref()
            .expect("ManagedRuntime dropped")
            .block_on(fut)
    }
}

impl Drop for ManagedRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            rt.shutdown_timeout(Duration::from_millis(300));
        }
    }
}

/// Bounded 120-second rolling window over cumulative `DnsTelemetrySnapshot::upstream_errors`
/// deltas so transient historical DNS glitches decay instead of permanently poisoning passive
/// network-health classification (`recentDnsFailures`).
struct DnsErrorRollingWindow {
    last_total: u64,
    buckets: VecDeque<(u64, u64)>,
}

impl DnsErrorRollingWindow {
    const fn new() -> Self {
        Self {
            last_total: 0,
            buckets: VecDeque::new(),
        }
    }

    fn record_and_recent_total(&mut self, now_sec: u64, current_total: u64) -> u64 {
        let window_secs = proxy_core::tracker::PASSIVE_HEALTH_WINDOW_SECS as u64;
        if current_total > self.last_total {
            let delta = current_total - self.last_total;
            self.last_total = current_total;
            if let Some(back) = self.buckets.back_mut()
                && back.0 == now_sec
            {
                back.1 = back.1.saturating_add(delta);
            } else {
                self.buckets.push_back((now_sec, delta));
            }
        } else if current_total < self.last_total {
            self.last_total = current_total;
            if current_total > 0 {
                self.buckets.push_back((now_sec, current_total));
            }
        }
        let cutoff = now_sec.saturating_sub(window_secs.saturating_sub(1));
        while let Some(&(sec, _)) = self.buckets.front() {
            if sec < cutoff {
                self.buckets.pop_front();
            } else {
                break;
            }
        }
        self.buckets.iter().map(|&(_, d)| d).sum()
    }

    fn reset_window_baseline(&mut self, current_total: u64) {
        self.last_total = current_total;
        self.buckets.clear();
    }
}

struct AndroidVpnRuntime {
    runtime: Arc<ManagedRuntime>,
    engine: Arc<ProxyEngine>,
    #[cfg(unix)]
    fd_bridge: Option<UnixPacketFdBridge>,
    protector: Arc<CallbackSocketProtector>,
    network_transitions: AtomicU64,
    last_network_handle: AtomicI64,
    has_network_baseline: AtomicBool,
    is_wifi: AtomicBool,
    has_ipv6: AtomicBool,
    dns_error_window: Mutex<DnsErrorRollingWindow>,
}

/// Fast, microsecond-only pointer swap lock for reading/installing the active `AndroidVpnRuntime`.
/// Never held across `rt.block_on(...)`, network fetches, `fd_bridge.stop()`, or `shutdown_timeout`.
static ANDROID_RUNTIME: Mutex<Option<AndroidVpnRuntime>> = Mutex::new(None);
/// Serializes `start_android_vpn_*` and `stop_android_vpn_*` lifecycle transitions outside `ANDROID_RUNTIME`.
static LIFECYCLE_LOCK: Mutex<()> = Mutex::new(());
/// Incremented by `stop_android_vpn_core()` before waiting on `LIFECYCLE_LOCK` so a concurrent stop
/// request cancels an in-flight `start_android_vpn_*` instead of installing a stale runtime.
static STOP_GENERATION: AtomicU64 = AtomicU64::new(0);
/// Persists Android debug diagnostic mode across VPN start/restart cycles within the process.
static ANDROID_DEBUG_LOGGING: AtomicBool = AtomicBool::new(false);
/// Serializes offline `ProfileManager::open_or_init` mutations so concurrent JNI calls never race on `profiles_index.json`.
static OFFLINE_PROFILE_LOCK: Mutex<()> = Mutex::new(());
/// Caches the most recent non-empty Android `state_dir` so `nativeFlushDns` (which takes no arguments)
/// can also remove `<state_dir>/fake_ip_cache.json` when VPN is disconnected.
static LAST_KNOWN_STATE_DIR: LazyLock<Mutex<Option<PathBuf>>> = LazyLock::new(|| Mutex::new(None));

fn record_state_dir(state_dir: &Path) {
    if !state_dir.as_os_str().is_empty() {
        *LAST_KNOWN_STATE_DIR.lock() = Some(state_dir.to_path_buf());
    }
}

fn sync_delays_from_router(router: &Router) {
    let snap = router.proxies_snapshot();
    let mut cache = OFFLINE_DELAY_CACHE.lock();
    for (name, info) in snap {
        if let Some(last) = info.history.last()
            && last.delay > 0
        {
            cache.insert(name, last.delay);
        }
    }
}

const DEFAULT_PROBE_URL: &str = "http://www.gstatic.com/generate_204";
const STALE_ACTIVE_DELAY_MAX_AGE_MS: u64 = 300_000;

fn seed_delays_into_router(router: &Router) {
    let cache = OFFLINE_DELAY_CACHE.lock();
    for (name, &delay) in cache.iter() {
        if delay > 0 {
            router.seed_delay_if_absent(name, delay);
        }
    }
}

fn maybe_spawn_active_leaf_delay_probe(
    handle: &tokio::runtime::Handle,
    engine: &Arc<ProxyEngine>,
    stale_after_ms: Option<u64>,
) {
    if engine.is_demo_sandbox() {
        return;
    }
    let router = engine.router();
    let leaf = router.effective_primary_outbound().effective_outbound;
    if leaf.is_empty() || leaf.eq_ignore_ascii_case("DIRECT") || leaf.eq_ignore_ascii_case("REJECT")
    {
        return;
    }
    let age = router.latest_delay_age_ms(&leaf);
    let should_probe = match stale_after_ms {
        None => age.is_none(),
        Some(max_age) => age.is_none_or(|a| a >= max_age),
    };
    if should_probe {
        handle.spawn(async move {
            if router
                .test_delay(&leaf, DEFAULT_PROBE_URL, Duration::from_millis(4000))
                .await
                .is_ok()
            {
                sync_delays_from_router(&router);
            }
        });
    }
}

fn collect_delays_map_from_router(router: &Router) -> HashMap<String, u64> {
    let mut out = OFFLINE_DELAY_CACHE.lock().clone();
    for (name, info) in router.proxies_snapshot() {
        if let Some(last) = info.history.last() {
            out.insert(name, last.delay);
        }
    }
    out
}

fn generate_ephemeral_api_secret() -> String {
    // 192 bits of OS CSPRNG entropy -> 48 hex chars
    let mut raw = [0u8; 24];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut raw);
    let mut out = String::with_capacity(48);
    for b in raw {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn is_non_loopback_dns_listen(spec: &str) -> bool {
    let trimmed = spec.trim();
    match trimmed.parse::<std::net::SocketAddr>() {
        Ok(addr) => !addr.ip().is_loopback(),
        Err(_) => true,
    }
}

fn is_non_loopback_controller(spec: &str) -> bool {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(port_str) = trimmed.strip_prefix("localhost:")
        && port_str.parse::<u16>().is_ok()
    {
        return false;
    }
    match trimmed.parse::<std::net::SocketAddr>() {
        Ok(addr) => !addr.ip().is_loopback(),
        Err(_) => true,
    }
}

fn enforce_android_local_only_config(cfg: &mut ClashConfig) {
    cfg.allow_lan = false;
    cfg.bind_address = "127.0.0.1".to_string();
    cfg.lan_allowed_ips.clear();
    cfg.authentication.clear();
    if is_non_loopback_dns_listen(&cfg.dns.listen) {
        cfg.dns.listen = "127.0.0.1:0".to_string();
    }
    if is_non_loopback_controller(&cfg.external_controller) {
        cfg.external_controller = "127.0.0.1:0".to_string();
    }
}

fn needs_local_only_sanitization(cfg: &ClashConfig) -> bool {
    cfg.allow_lan
        || cfg.bind_address != "127.0.0.1"
        || !cfg.lan_allowed_ips.is_empty()
        || !cfg.authentication.is_empty()
        || is_non_loopback_dns_listen(&cfg.dns.listen)
        || is_non_loopback_controller(&cfg.external_controller)
}

fn yaml_mentions_listener_exposure(yaml_text: &str) -> bool {
    let lower = yaml_text.to_ascii_lowercase();
    lower.contains("allow-lan")
        || lower.contains("allow_lan")
        || lower.contains("bind-address")
        || lower.contains("bind_address")
        || lower.contains("lan-allowed-ips")
        || lower.contains("lan_allowed_ips")
        || lower.contains("authentication")
        || lower.contains("external-controller")
        || lower.contains("external_controller")
}

fn sanitize_android_prepared_yaml(cfg: &mut ClashConfig, yaml: &mut String) -> Result<(), String> {
    if needs_local_only_sanitization(cfg) || yaml_mentions_listener_exposure(yaml) {
        enforce_android_local_only_config(cfg);
        *yaml = cfg
            .to_disk_yaml_string()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    } else {
        enforce_android_local_only_config(cfg);
    }
    Ok(())
}

fn strip_yaml_scalar_value(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"') {
        if let Some(end) = inner.find('"') {
            return inner[..end].trim();
        }
    } else if let Some(inner) = trimmed.strip_prefix('\'')
        && let Some(end) = inner.find('\'')
    {
        return inner[..end].trim();
    }
    let without_comment = trimmed
        .split_once(" #")
        .map(|(v, _)| v)
        .or_else(|| trimmed.split_once("\t#").map(|(v, _)| v))
        .unwrap_or(trimmed);
    without_comment.trim()
}

fn rewrite_flow_dns_listen_line(line: &str) -> Option<String> {
    let brace_start = line.find('{')?;
    let brace_end = line.rfind('}')?;
    if brace_end <= brace_start {
        return None;
    }
    let body = &line[brace_start + 1..brace_end];
    let mut changed = false;
    let mut parts: Vec<String> = Vec::new();
    for part in body.split(',') {
        if let Some((k_raw, v_raw)) = part.split_once(':') {
            let k_clean = k_raw.trim().trim_matches('"').trim_matches('\'');
            if k_clean.eq_ignore_ascii_case("listen") {
                let v_clean = strip_yaml_scalar_value(v_raw);
                if is_non_loopback_dns_listen(v_clean) {
                    changed = true;
                    parts.push(format!("{k_raw}: \"127.0.0.1:0\""));
                    continue;
                }
            }
        }
        parts.push(part.to_string());
    }
    if changed {
        Some(format!(
            "{}{{{}}}{}",
            &line[..brace_start],
            parts.join(","),
            &line[brace_end + 1..]
        ))
    } else {
        None
    }
}

/// Sanitize non-loopback `dns.listen` entries inside raw Clash YAML text before passing to
/// `import_unified_transactional` / `import_unified_input_with_compat` so Android persists
/// strictly local-only YAML in a single atomic commit while preserving the complete
/// `CompatibilityReport` (unsupported proxies, pruned providers, emptied groups, etc.).
fn sanitize_yaml_dns_listen_for_android(raw_yaml: &str) -> Cow<'_, str> {
    if !raw_yaml.to_ascii_lowercase().contains("listen") {
        return Cow::Borrowed(raw_yaml);
    }
    let mut in_dns_section = false;
    let mut changed = false;
    let mut out_lines: Vec<Cow<'_, str>> = Vec::new();
    for line in raw_yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out_lines.push(Cow::Borrowed(line));
            continue;
        }
        let is_top_level = !line.starts_with(' ') && !line.starts_with('\t');
        if is_top_level {
            if let Some((k_raw, rest)) = line.split_once(':') {
                let k_clean = k_raw.trim().trim_matches('"').trim_matches('\'');
                if k_clean.eq_ignore_ascii_case("dns") {
                    if rest.trim_start().starts_with('{') {
                        in_dns_section = false;
                        if let Some(rewritten) = rewrite_flow_dns_listen_line(line) {
                            changed = true;
                            out_lines.push(Cow::Owned(rewritten));
                            continue;
                        }
                    } else {
                        in_dns_section = true;
                    }
                    out_lines.push(Cow::Borrowed(line));
                    continue;
                }
            }
            in_dns_section = false;
            out_lines.push(Cow::Borrowed(line));
            continue;
        }
        if in_dns_section && let Some((k_raw, v_raw)) = trimmed.split_once(':') {
            let k_clean = k_raw.trim().trim_matches('"').trim_matches('\'');
            if k_clean.eq_ignore_ascii_case("listen") {
                let v_clean = strip_yaml_scalar_value(v_raw);
                if is_non_loopback_dns_listen(v_clean) {
                    let indent_len = line.len() - line.trim_start().len();
                    let indent = &line[..indent_len];
                    changed = true;
                    out_lines.push(Cow::Owned(format!("{indent}listen: \"127.0.0.1:0\"")));
                    continue;
                }
            }
        }
        out_lines.push(Cow::Borrowed(line));
    }
    if changed {
        Cow::Owned(out_lines.join("\n"))
    } else {
        Cow::Borrowed(raw_yaml)
    }
}

fn derive_subscription_profile_name(raw_input: &str, normalized_url: &str) -> String {
    if let Some(hint) = extract_clash_deeplink_name(raw_input) {
        let trimmed = hint.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let after_scheme = normalized_url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(normalized_url);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let clean = host.trim();
    if !clean.is_empty() && clean.parse::<std::net::IpAddr>().is_err() {
        format!("Sub ({clean})")
    } else {
        "HTTPS Subscription".to_string()
    }
}

fn engine_state_dir_opt(engine: &ProxyEngine) -> Option<PathBuf> {
    let d = engine.state_dir();
    (!d.as_os_str().is_empty()).then_some(d)
}

fn build_rule_sanitization_json(rep: &RuleSanitizationReport, mode: RunMode) -> serde_json::Value {
    serde_json::json!({
        "inputRuleCount": rep.input_rule_count,
        "keptRuleCount": rep.kept_rule_count,
        "filteredRuleCount": rep.filtered_rule_count,
        "synthesizedMatchFallback": rep.synthesized_match_fallback,
        "matchOnlyFallback": rep.match_only_fallback,
        "matchFallbackTarget": rep.match_fallback_target,
        "warningSummary": rep.warning_summary(mode).map(|w| redact_sensitive_text(&w)),
    })
}

fn build_compatibility_report_json(
    compat: &CompatibilityReport,
    mode: RunMode,
) -> serde_json::Value {
    let skipped_proxies: Vec<serde_json::Value> = compat
        .skipped_proxies
        .iter()
        .map(|s| {
            serde_json::json!({
                "name": s.name,
                "protocol": s.protocol,
                "reason": redact_sensitive_text(&s.reason),
            })
        })
        .collect();
    let pruned_rule_providers: Vec<serde_json::Value> = compat
        .pruned_rule_providers
        .iter()
        .map(|p| {
            serde_json::json!({
                "name": p.name,
                "providerType": p.provider_type,
                "format": p.format,
                "reason": redact_sensitive_text(&p.reason),
            })
        })
        .collect();
    let emptied_groups: Vec<serde_json::Value> = compat
        .emptied_groups
        .iter()
        .map(|g| {
            serde_json::json!({
                "name": g.name,
                "reason": g.reason.as_str(),
                "fallback": g.fallback,
                "detail": redact_sensitive_text(&g.detail),
            })
        })
        .collect();
    let rewritten_rules: Vec<serde_json::Value> = compat
        .rewritten_rules
        .iter()
        .map(|r| {
            serde_json::json!({
                "originalRule": redact_sensitive_text(&r.original_rule),
                "originalTarget": r.original_target,
                "rewrittenTarget": r.rewritten_target,
                "reason": redact_sensitive_text(&r.reason),
            })
        })
        .collect();
    let downgraded_groups: Vec<serde_json::Value> = compat
        .downgraded_groups
        .iter()
        .map(|d| {
            serde_json::json!({
                "name": d.name,
                "originalType": d.original_type,
                "mappedType": d.mapped_type,
                "reason": redact_sensitive_text(&d.reason),
                "strictViolation": d.is_strict_violation(),
            })
        })
        .collect();
    let warning_summary = compat
        .warning_summary(mode)
        .map(|w| redact_sensitive_text(&w));
    serde_json::json!({
        "skippedProxies": skipped_proxies,
        "prunedRuleProviders": pruned_rule_providers,
        "emptiedGroups": emptied_groups,
        "rewrittenRules": rewritten_rules,
        "downgradedGroups": downgraded_groups,
        "inputRuleCount": compat.input_rule_count,
        "keptRuleCount": compat.kept_rule_count,
        "filteredRuleCount": compat.filtered_rule_count,
        "synthesizedMatchFallback": compat.synthesized_match_fallback,
        "matchOnlyFallback": compat.match_only_fallback,
        "matchOnlyFallbackTarget": compat.match_only_fallback_target,
        "warningSummary": warning_summary,
        "hasIssues": compat.has_issues(),
    })
}

fn serialize_profile_metadata_json(meta: &ProfileMetadata) -> serde_json::Value {
    let mut val = serde_json::to_value(meta).unwrap_or_else(|_| serde_json::json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "lastSkippedCount".to_string(),
            serde_json::json!(meta.last_skipped_count),
        );
        obj.insert(
            "lastFilteredRuleCount".to_string(),
            serde_json::json!(meta.last_filtered_rule_count),
        );
        obj.insert(
            "lastEmptiedGroupCount".to_string(),
            serde_json::json!(meta.last_emptied_group_count),
        );
        obj.insert(
            "lastPrunedProviderCount".to_string(),
            serde_json::json!(meta.last_pruned_provider_count),
        );
        obj.insert(
            "lastRewrittenRuleCount".to_string(),
            serde_json::json!(meta.last_rewritten_rule_count),
        );
        obj.insert(
            "lastDowngradedGroupCount".to_string(),
            serde_json::json!(meta.last_downgraded_group_count),
        );
        obj.insert(
            "matchOnlyFallbackTarget".to_string(),
            serde_json::json!(meta.match_only_fallback_target),
        );
    }
    val
}

fn serialize_profiles_snapshot_json(snap: &ProfilesSnapshot) -> serde_json::Value {
    let profiles: Vec<serde_json::Value> = snap
        .profiles
        .iter()
        .map(serialize_profile_metadata_json)
        .collect();
    serde_json::json!({
        "active_profile_id": snap.active_profile_id,
        "onboarding_completed": snap.onboarding_completed,
        "secret_backend": snap.secret_backend,
        "profiles": profiles,
    })
}

fn prepare_android_yaml_update(
    mgr: &ProfileManager,
    profile_id: &str,
    yaml_text: &str,
    live_fallback_cfg: Option<&ClashConfig>,
    state_dir: Option<&Path>,
) -> Result<PreparedYamlUpdate, String> {
    let prev_disk_cfg = mgr.load_profile_config_by_id(profile_id);
    let mut parsed = ClashConfig::from_yaml_str_unchecked(yaml_text)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    if let Some(ref prev) = prev_disk_cfg {
        parsed.restore_redacted_from(prev);
    }
    if let Some(live_prev) = live_fallback_cfg {
        parsed.restore_redacted_from(live_prev);
    }
    let needs_sanitize = needs_local_only_sanitization(&parsed);
    enforce_android_local_only_config(&mut parsed);

    let sanitized_yaml_owned;
    let should_preserve_raw = !yaml_text.contains(REDACTED_SECRET)
        && !needs_sanitize
        && !yaml_mentions_listener_exposure(yaml_text);
    let effective_yaml = if should_preserve_raw {
        yaml_text
    } else {
        sanitized_yaml_owned = parsed
            .to_disk_yaml_string()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        sanitized_yaml_owned.as_str()
    };

    let mut prepared = mgr
        .prepare_yaml_update_with_fallback(
            profile_id,
            effective_yaml,
            live_fallback_cfg,
            state_dir,
            None,
        )
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    sanitize_android_prepared_yaml(&mut prepared.config, &mut prepared.yaml)?;
    if should_preserve_raw {
        prepared.yaml = yaml_text.to_string();
    }
    Ok(prepared)
}

fn clear_pending_jni_exception(env: &mut JNIEnv<'_>) -> bool {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
        true
    } else {
        false
    }
}

fn jstring_to_rust(env: &mut JNIEnv<'_>, s: &JString<'_>) -> Result<String, String> {
    if s.is_null() {
        return Ok(String::new());
    }
    match env.get_string(s) {
        Ok(val) => Ok(val.into()),
        Err(e) => {
            clear_pending_jni_exception(env);
            Err(format!("JNI string read error: {e}"))
        }
    }
}

fn rust_to_jstring<'a>(env: &mut JNIEnv<'a>, s: &str) -> jstring {
    match env.new_string(s) {
        Ok(js) => js.into_raw(),
        Err(_) => {
            clear_pending_jni_exception(env);
            ptr::null_jstring()
        }
    }
}

fn jni_json_guarded<'local, F>(mut env: JNIEnv<'local>, f: F) -> jstring
where
    F: FnOnce(&mut JNIEnv<'local>) -> Result<serde_json::Value, String>,
{
    let out = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut env))) {
        Ok(Ok(val)) => val.to_string(),
        Ok(Err(err)) => serde_json::json!({
            "ok": false,
            "error": redact_sensitive_text(&err),
        })
        .to_string(),
        Err(_) => {
            clear_pending_jni_exception(&mut env);
            serde_json::json!({
                "ok": false,
                "error": "internal Rust JNI panic",
            })
            .to_string()
        }
    };
    rust_to_jstring(&mut env, &out)
}

fn jni_bool_guarded<F>(f: F) -> jboolean
where
    F: FnOnce() -> bool,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(true) => JNI_TRUE,
        Ok(false) | Err(_) => JNI_FALSE,
    }
}

fn jni_bool_env_guarded<'local, F>(mut env: JNIEnv<'local>, f: F) -> jboolean
where
    F: FnOnce(&mut JNIEnv<'local>) -> bool,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut env))) {
        Ok(true) => JNI_TRUE,
        Ok(false) => JNI_FALSE,
        Err(_) => {
            clear_pending_jni_exception(&mut env);
            JNI_FALSE
        }
    }
}

mod ptr {
    use jni::sys::jstring;
    pub const fn null_jstring() -> jstring {
        std::ptr::null_mut()
    }
}

fn build_android_socket_protector(
    env: &mut JNIEnv<'_>,
    jvm: Arc<JavaVM>,
    vpn_service: &JObject<'_>,
    vpn_service_ref: GlobalRef,
) -> Result<Arc<CallbackSocketProtector>, String> {
    #[cfg(unix)]
    {
        let cls = env.get_object_class(vpn_service).map_err(|e| {
            clear_pending_jni_exception(env);
            format!("get_object_class(vpnService) failed: {e}")
        })?;
        let protect_mid = env
            .get_method_id(cls, "protectSocket", "(I)Z")
            .map_err(|e| {
                clear_pending_jni_exception(env);
                format!("get_method_id(protectSocket) failed: {e}")
            })?;

        Ok(Arc::new(CallbackSocketProtector::new_unix(
            "android-vpn-protect",
            false,
            move |fd: i32| {
                let invoke_protect = |jenv: &mut JNIEnv<'_>| -> io::Result<bool> {
                    // SAFETY: `vpn_service_ref` is a live `GlobalRef` to the `VpnService` object
                    // from which `protect_mid` (`protectSocket(I)Z`) was looked up, and the single
                    // `jint` argument matches `(I)Z` with primitive `Boolean` return type.
                    let call_res = unsafe {
                        jenv.call_method_unchecked(
                            &vpn_service_ref,
                            protect_mid,
                            ReturnType::Primitive(Primitive::Boolean),
                            &[jvalue { i: fd }],
                        )
                    };
                    if jenv.exception_check().unwrap_or(false) {
                        let _ = jenv.exception_clear();
                        return Err(io::Error::other(format!(
                            "JNI call protectSocket({fd}) threw a Java exception (cleared)"
                        )));
                    }
                    let res = match call_res {
                        Ok(v) => v,
                        Err(jni::errors::Error::JavaException) => {
                            let _ = jenv.exception_clear();
                            return Err(io::Error::other(format!(
                                "JNI call protectSocket({fd}) threw JavaException (cleared)"
                            )));
                        }
                        Err(e) => {
                            let _ = jenv.exception_clear();
                            return Err(io::Error::other(format!(
                                "JNI call protectSocket({fd}) failed: {e}"
                            )));
                        }
                    };
                    res.z().map_err(|e| {
                        let _ = jenv.exception_clear();
                        io::Error::other(format!("JNI boolean decode failed: {e}"))
                    })
                };

                let ok = match jvm.get_env() {
                    Ok(mut jenv) => invoke_protect(&mut jenv)?,
                    Err(_) => {
                        let mut guard = jvm.attach_current_thread().map_err(|e| {
                            io::Error::other(format!("JNI attach_current_thread failed: {e}"))
                        })?;
                        invoke_protect(&mut guard)?
                    }
                };
                if !ok {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "Android VpnService.protect({fd}) returned false — refusing unprotected outbound socket to prevent VPN loop"
                        ),
                    ));
                }
                Ok(())
            },
        )))
    }
    #[cfg(not(unix))]
    {
        let _ = (env, jvm, vpn_service, vpn_service_ref);
        Ok(Arc::new(CallbackSocketProtector::counting(
            "android-vpn-protect",
            false,
        )))
    }
}

struct JniAndroidKeystoreWrapper {
    jvm: Arc<JavaVM>,
    helper_ref: GlobalRef,
    wrap_mid: JMethodID,
    unwrap_mid: JMethodID,
}

impl JniAndroidKeystoreWrapper {
    fn invoke_byte_array_method(
        &self,
        mid: JMethodID,
        method_name: &str,
        input: &[u8],
    ) -> io::Result<Vec<u8>> {
        let invoke = |jenv: &mut JNIEnv<'_>| -> io::Result<Vec<u8>> {
            jenv.with_local_frame(8, |env| -> jni::errors::Result<io::Result<Vec<u8>>> {
                let in_arr = match env.byte_array_from_slice(input) {
                    Ok(a) => a,
                    Err(e) => {
                        clear_pending_jni_exception(env);
                        return Ok(Err(io::Error::other(format!(
                            "JNI {method_name} input byte[] alloc failed: {e}"
                        ))));
                    }
                };
                // SAFETY: `helper_ref` is a live `GlobalRef` to `AndroidKeystoreVault`, `mid` was
                // resolved on its class with exact signature `([B)[B`, and `in_arr` is a valid
                // local `jbyteArray` reference for the duration of this call.
                let call_res = unsafe {
                    env.call_method_unchecked(
                        &self.helper_ref,
                        mid,
                        ReturnType::Array,
                        &[jvalue { l: in_arr.as_raw() }],
                    )
                };
                if clear_pending_jni_exception(env) {
                    return Ok(Err(io::Error::other(format!(
                        "JNI {method_name} threw a Java exception (cleared)"
                    ))));
                }
                let val = match call_res {
                    Ok(v) => v,
                    Err(e) => {
                        clear_pending_jni_exception(env);
                        return Ok(Err(io::Error::other(format!(
                            "JNI {method_name} call failed: {e}"
                        ))));
                    }
                };
                let obj = match val.l() {
                    Ok(o) => o,
                    Err(e) => {
                        clear_pending_jni_exception(env);
                        return Ok(Err(io::Error::other(format!(
                            "JNI {method_name} return decode failed: {e}"
                        ))));
                    }
                };
                if obj.is_null() {
                    return Ok(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Android Keystore {method_name} returned null"),
                    )));
                }
                let out_arr = JByteArray::from(obj);
                Ok(env.convert_byte_array(out_arr).map_err(|e| {
                    clear_pending_jni_exception(env);
                    io::Error::other(format!("JNI {method_name} output byte[] copy failed: {e}"))
                }))
            })
            .map_err(|e| io::Error::other(format!("JNI {method_name} local frame failed: {e}")))?
        };

        match self.jvm.get_env() {
            Ok(mut jenv) => invoke(&mut jenv),
            Err(_) => {
                let mut guard = self.jvm.attach_current_thread().map_err(|e| {
                    io::Error::other(format!(
                        "JNI attach_current_thread for {method_name} failed: {e}"
                    ))
                })?;
                invoke(&mut guard)
            }
        }
    }
}

impl VaultMasterKeyWrapper for JniAndroidKeystoreWrapper {
    fn backend_name(&self) -> &'static str {
        "android-keystore-wrapped-aes-256-gcm"
    }

    fn wrap_master_key(&self, raw_key: &[u8]) -> io::Result<Vec<u8>> {
        let wrapped = self.invoke_byte_array_method(self.wrap_mid, "wrapMasterKey", raw_key)?;
        if wrapped.len() < 12 + 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Android Keystore wrapMasterKey returned truncated ciphertext",
            ));
        }
        Ok(wrapped)
    }

    fn unwrap_master_key(&self, wrapped: &[u8]) -> io::Result<Vec<u8>> {
        let plain = self.invoke_byte_array_method(self.unwrap_mid, "unwrapMasterKey", wrapped)?;
        if plain.len() != 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Android Keystore unwrapMasterKey returned {} bytes (expected 32)",
                    plain.len()
                ),
            ));
        }
        Ok(plain)
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeRegisterVaultKeyWrapper<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    vault_helper: JObject<'local>,
) -> jboolean {
    jni_bool_env_guarded(env, |env| {
        if vault_helper.is_null() {
            return false;
        }
        let Ok(jvm) = env.get_java_vm() else {
            clear_pending_jni_exception(env);
            return false;
        };
        let Ok(cls) = env.get_object_class(&vault_helper) else {
            clear_pending_jni_exception(env);
            return false;
        };
        let Ok(wrap_mid) = env.get_method_id(&cls, "wrapMasterKey", "([B)[B") else {
            clear_pending_jni_exception(env);
            return false;
        };
        let Ok(unwrap_mid) = env.get_method_id(&cls, "unwrapMasterKey", "([B)[B") else {
            clear_pending_jni_exception(env);
            return false;
        };
        let Ok(helper_ref) = env.new_global_ref(&vault_helper) else {
            clear_pending_jni_exception(env);
            return false;
        };
        register_vault_master_key_wrapper(Arc::new(JniAndroidKeystoreWrapper {
            jvm: Arc::new(jvm),
            helper_ref,
            wrap_mid,
            unwrap_mid,
        }));
        true
    })
}

fn shutdown_runtime_outside_lock(#[allow(unused_mut)] mut prev: AndroidVpnRuntime) {
    sync_delays_from_router(&prev.engine.router());
    #[cfg(unix)]
    if let Some(mut fb) = prev.fd_bridge.take() {
        fb.stop();
    }
    prev.engine.shutdown();
    clear_global_socket_protector();
    proxy_core::platform::socket_protect::set_os_underlying_ipv6_available(None);
    // Drop `prev` (releasing the global `Arc<ManagedRuntime>` ref): shuts down
    // immediately in <=300ms when no JNI `block_on` is in flight, or cleanly
    // after the last in-flight JNI `block_on` exits.
    drop(prev);
}

fn hash_canonical_json(val: &serde_json::Value, hasher: &mut impl std::hash::Hasher) {
    use std::hash::Hash;
    match val {
        serde_json::Value::Null => 0u8.hash(hasher),
        serde_json::Value::Bool(b) => {
            1u8.hash(hasher);
            b.hash(hasher);
        }
        serde_json::Value::Number(n) => {
            2u8.hash(hasher);
            n.to_string().hash(hasher);
        }
        serde_json::Value::String(s) => {
            3u8.hash(hasher);
            s.hash(hasher);
        }
        serde_json::Value::Array(arr) => {
            4u8.hash(hasher);
            arr.len().hash(hasher);
            for item in arr {
                hash_canonical_json(item, hasher);
            }
        }
        serde_json::Value::Object(map) => {
            5u8.hash(hasher);
            map.len().hash(hasher);
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            for k in keys {
                k.hash(hasher);
                if let Some(v) = map.get(k) {
                    hash_canonical_json(v, hasher);
                }
            }
        }
    }
}

fn dns_config_fingerprint(cfg: &ClashConfig) -> u64 {
    use std::hash::Hasher;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    let mut dns = cfg.dns_with_merged_hosts();
    dns.listen.clear();
    dns.ipv6 = false;
    if let Ok(val) = serde_json::to_value(&dns) {
        hash_canonical_json(&val, &mut hasher);
    }
    hasher.finish()
}

fn offline_config_fingerprint(cfg: &ClashConfig, state_dir: Option<&Path>) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    state_dir.hash(&mut hasher);
    if let Ok(val) = serde_json::to_value(cfg) {
        hash_canonical_json(&val, &mut hasher);
    }
    hasher.finish()
}

fn build_offline_router(
    cfg: &ClashConfig,
    saved_selections: &HashMap<String, String>,
    state_dir: Option<&Path>,
) -> Result<(Router, proxy_core::router::geodata::GeoDataStatus), String> {
    let normalized = default_selected_groups_for_config(cfg, saved_selections);
    let (mmdb_opt, geo_status) = if let Some(dir) = state_dir {
        let gm = GeoDataManager::new(dir, Vec::new());
        (gm.mmdb_reader(), gm.status())
    } else {
        (None, GeoDataManager::builtin_status())
    };
    let dns = Arc::new(
        FakeIpDnsEngine::new(&cfg.dns_with_merged_hosts())
            .map_err(|e| redact_sensitive_text(&e.to_string()))?,
    );
    let outbounds = build_outbounds_with_dns(&cfg.proxies, &[], Some(Arc::clone(&dns)))
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let router = Router::with_providers_mmdb_and_state_dir(
        cfg.mode,
        outbounds,
        &cfg.proxy_groups,
        &cfg.rules,
        &cfg.rule_providers,
        mmdb_opt,
        state_dir,
        dns,
    )
    .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    router.set_unified_delay(cfg.unified_delay);
    router.set_low_power_mode(true);
    router.apply_saved_selections(&normalized);
    seed_delays_into_router(&router);
    Ok((router, geo_status))
}

fn get_or_build_offline_router(
    cfg: &ClashConfig,
    saved_selections: &HashMap<String, String>,
    state_dir: Option<&Path>,
) -> Result<
    (
        Arc<Router>,
        proxy_core::router::geodata::GeoDataStatus,
        Arc<tokio::runtime::Runtime>,
    ),
    String,
> {
    if let Some(dir) = state_dir {
        record_state_dir(dir);
    }
    let normalized = default_selected_groups_for_config(cfg, saved_selections);
    let config_fp = offline_config_fingerprint(cfg, state_dir);
    let state_dir_buf = state_dir.map(Path::to_path_buf);

    {
        let guard = OFFLINE_ROUTER_CACHE.lock();
        if let Some(cached) = guard.as_ref()
            && cached.state_dir == state_dir_buf
            && cached.config_fp == config_fp
            && let (Some(router), Some(runtime)) = (&cached.router, &cached.runtime)
        {
            router.set_mode(cfg.mode);
            router.set_unified_delay(cfg.unified_delay);
            router.apply_saved_selections(&normalized);
            seed_delays_into_router(router);
            return Ok((
                Arc::clone(router),
                cached.geodata_status.clone(),
                Arc::clone(runtime),
            ));
        }
    }

    let runtime = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("rc-android-offline")
            .build()
            .map_err(|e| format!("Tokio init failed: {e}"))?,
    );
    let (router_raw, geo_status) = {
        let _enter = runtime.enter();
        build_offline_router(cfg, &normalized, state_dir)?
    };
    let router = Arc::new(router_raw);
    let dns_fp = dns_config_fingerprint(cfg);

    let prev = {
        let mut guard = OFFLINE_ROUTER_CACHE.lock();
        guard.replace(CachedOfflineRouter {
            state_dir: state_dir_buf,
            config_fp,
            dns_fp,
            geodata_status: geo_status.clone(),
            router: Some(Arc::clone(&router)),
            runtime: Some(Arc::clone(&runtime)),
        })
    };
    drop(prev);

    Ok((router, geo_status, runtime))
}

fn compute_offline_effective_summary(
    cfg: &ClashConfig,
    saved_selections: &HashMap<String, String>,
    state_dir: Option<&Path>,
) -> EffectiveOutboundSummary {
    if let Ok((router, _, _)) = get_or_build_offline_router(cfg, saved_selections, state_dir) {
        return router.effective_primary_outbound();
    }
    EffectiveOutboundSummary {
        mode: cfg.mode,
        primary_group: cfg.proxy_groups.first().map(|g| g.name.clone()),
        selected_member: None,
        effective_outbound: "DIRECT".to_string(),
        effective_protocol: "DIRECT".to_string(),
        chains: vec!["DIRECT".to_string()],
    }
}

fn build_ordered_groups_json(cfg: &ClashConfig, router: &Router) -> Vec<serde_json::Value> {
    let snap = router.proxies_snapshot();
    let mut ordered_names: Vec<String> = cfg.proxy_groups.iter().map(|g| g.name.clone()).collect();
    if !ordered_names.iter().any(|n| n == "GLOBAL") && snap.contains_key("GLOBAL") {
        ordered_names.push("GLOBAL".to_string());
    }
    let mut out = Vec::with_capacity(ordered_names.len());
    for name in ordered_names {
        if let Some(info) = snap.get(&name) {
            out.push(serde_json::json!({
                "name": info.name,
                "type": info.proxy_type,
                "now": info.now,
                "all": info.all.clone().unwrap_or_default(),
                "effectiveOutbound": info.effective_outbound,
                "effectiveProtocol": info.effective_protocol,
                "chains": info.chains.clone().unwrap_or_default(),
            }));
        }
    }
    out
}

fn primary_selector_group_name(cfg: &ClashConfig) -> String {
    cfg.proxy_groups
        .iter()
        .find(|g| {
            g.group_type == ProxyGroupType::Select && (g.name == "PROXY" || g.name == "🚀 Proxy")
        })
        .or_else(|| {
            cfg.proxy_groups
                .iter()
                .find(|g| g.group_type == ProxyGroupType::Select)
        })
        .map(|g| g.name.clone())
        .unwrap_or_else(|| "PROXY".to_string())
}

fn live_runtime_and_engine() -> Option<(Arc<ManagedRuntime>, Arc<ProxyEngine>)> {
    let guard = ANDROID_RUNTIME.lock();
    guard
        .as_ref()
        .map(|rt| (Arc::clone(&rt.runtime), Arc::clone(&rt.engine)))
}

/// Pure-Rust core implementation of `nativeStartVpn` (backwards-compatible wrapper without explicit `state_dir`).
pub fn start_android_vpn_core(
    #[cfg(unix)] owned_tun_fd: Option<OwnedFd>,
    yaml_str: &str,
    is_demo: bool,
    protector: Arc<CallbackSocketProtector>,
) -> Result<serde_json::Value, String> {
    start_android_vpn_with_state_dir(
        #[cfg(unix)]
        owned_tun_fd,
        None,
        yaml_str,
        is_demo,
        protector,
    )
}

/// Pure-Rust core implementation of `nativeStartVpnWithStateDir` with strict RAII `OwnedFd` ownership
/// and persistent `ProfileManager` state restoration.
///
/// Guarantees:
/// - `owned_tun_fd` is owned from entry: ANY failure drops `owned_tun_fd` deterministically (`close(fd)`)
///   AND rolls back any partially started `ProxyEngine`, `SocketProtector`, and Tokio runtime.
/// - When `state_dir` is supplied, opens `ProfileManager::open_or_init(state_dir)`, restores all
///   saved nodes and group selections (`selected_groups`), and attaches `ProfileManager` to the live
///   engine so changes made while VPN is running persist across restarts.
pub fn start_android_vpn_with_state_dir(
    #[cfg(unix)] owned_tun_fd: Option<OwnedFd>,
    state_dir: Option<&Path>,
    yaml_str: &str,
    is_demo: bool,
    protector: Arc<CallbackSocketProtector>,
) -> Result<serde_json::Value, String> {
    start_android_vpn_with_options(
        #[cfg(unix)]
        owned_tun_fd,
        state_dir,
        yaml_str,
        is_demo,
        true,
        protector,
    )
}

pub fn start_android_vpn_with_options(
    #[cfg(unix)] owned_tun_fd: Option<OwnedFd>,
    state_dir: Option<&Path>,
    yaml_str: &str,
    is_demo: bool,
    enable_ipv6: bool,
    protector: Arc<CallbackSocketProtector>,
) -> Result<serde_json::Value, String> {
    start_android_vpn_with_state_dir_and_jvm(
        #[cfg(unix)]
        owned_tun_fd,
        state_dir,
        yaml_str,
        is_demo,
        enable_ipv6,
        protector,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn start_android_vpn_with_state_dir_and_jvm(
    #[cfg(unix)] owned_tun_fd: Option<OwnedFd>,
    state_dir: Option<&Path>,
    yaml_str: &str,
    is_demo: bool,
    enable_ipv6: bool,
    protector: Arc<CallbackSocketProtector>,
    jvm: Option<Arc<JavaVM>>,
) -> Result<serde_json::Value, String> {
    if let Some(dir) = state_dir {
        record_state_dir(dir);
    }
    let _lifecycle_guard = LIFECYCLE_LOCK.lock();
    let start_gen = STOP_GENERATION.load(Ordering::Acquire);

    // Swap out any previous runtime under `ANDROID_RUNTIME` in microseconds, then shut down outside it.
    let prev_rt = ANDROID_RUNTIME.lock().take();
    if let Some(prev) = prev_rt {
        shutdown_runtime_outside_lock(prev);
    }

    // Harvest any verified positive proxy/bootstrap DNS cache entries from offline latency testing,
    // and drop the offline router + runtime BEFORE installing the new global SocketProtector so
    // any unprotected offline sockets close cleanly.
    let cached_offline = OFFLINE_ROUTER_CACHE.lock().take();
    let offline_dns_seed: Option<(Option<PathBuf>, u64, PositiveDnsCacheSeed)> =
        cached_offline.as_ref().and_then(|c| {
            c.router.as_ref().map(|r| {
                (
                    c.state_dir.clone(),
                    c.dns_fp,
                    r.dns().export_positive_proxy_cache_seed(),
                )
            })
        });
    drop(cached_offline);
    clear_offline_router_cache();

    // 1. Install `VpnService.protect(fd)` global SocketProtector BEFORE starting ProxyEngine!
    set_global_socket_protector(Arc::clone(&protector) as _);

    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder
        .worker_threads(4)
        .enable_all()
        .thread_name("rc-android-tokio");
    if let Some(jvm_for_workers) = jvm {
        rt_builder.on_thread_start(move || {
            let _ = jvm_for_workers.attach_current_thread_as_daemon();
        });
    }

    let rt = match rt_builder.build() {
        Ok(r) => r,
        Err(e) => {
            clear_global_socket_protector();
            // `owned_tun_fd` drops here via RAII -> `close(fd)` guaranteed!
            return Err(format!("Tokio runtime init failed: {e}"));
        }
    };

    let ephemeral_secret = generate_ephemeral_api_secret();

    let startup_res = rt.block_on(async {
        let eng = if is_demo {
            let e = ProxyEngine::start_demo(
                Some(0),
                Some("127.0.0.1:0".into()),
                Some("127.0.0.1:0".into()),
            )
            .await
            .map_err(|e| format!("start_demo failed: {e}"))?;
            e.set_preconnect_policy(PreconnectPolicy::Mobile);
            let mut cfg = e.config_snapshot();
            enforce_android_local_only_config(&mut cfg);
            cfg.tun.enable = true;
            cfg.tun.auto_route = false;
            cfg.tun.dns_hijack = true;
            cfg.tun.ipv6 = enable_ipv6;
            cfg.dns.ipv6 = enable_ipv6;
            cfg.secret = Some(ephemeral_secret.clone());
            let yaml = match cfg.to_yaml_string() {
                Ok(y) => y,
                Err(err) => {
                    e.shutdown();
                    return Err(format!("serialize demo yaml: {err}"));
                }
            };
            if let Err(err) = e.reload_yaml(&yaml).await {
                e.shutdown();
                return Err(format!("enable demo virtual tun: {err}"));
            }
            if let Some(dir) = state_dir
                && let Ok(mgr) = ProfileManager::open_or_init(dir)
            {
                e.attach_profile_manager(mgr);
            }
            e
        } else if let Some(dir) = state_dir {
            let mgr = ProfileManager::open_or_init(dir)
                .map_err(|e| redact_sensitive_text(&format!("profile storage init failed: {e}")))?;
            let (mut cfg, _) = mgr
                .load_active_config()
                .map_err(|e| redact_sensitive_text(&format!("load active profile failed: {e}")))?;

            // Migrate legacy Keystore YAML if ProfileManager is still on untouched 0-node starter
            if cfg.proxies.is_empty() && !yaml_str.trim().is_empty() {
                let migrated = mgr
                    .import_unified_input(yaml_str, Some("Migrated Profile"), true, true)
                    .await
                    .map_err(|e| redact_sensitive_text(&format!("invalid profile: {e}")))?;
                cfg = migrated.config;
            }

            if needs_local_only_sanitization(&cfg) {
                enforce_android_local_only_config(&mut cfg);
                let _ = mgr.persist_active_yaml(&cfg, None, None);
            } else {
                enforce_android_local_only_config(&mut cfg);
            }
            cfg.mixed_port = 0;
            cfg.dns.listen = "127.0.0.1:0".to_string();
            cfg.tun.enable = true;
            cfg.tun.auto_route = false;
            cfg.tun.dns_hijack = true;
            cfg.tun.ipv6 = enable_ipv6;
            cfg.dns.ipv6 = enable_ipv6;
            if cfg.secret.as_ref().is_none_or(|s| s.trim().is_empty()) {
                cfg.secret = Some(ephemeral_secret.clone());
            }

            let target_dns_fp = dns_config_fingerprint(&cfg);
            let matched_seed = offline_dns_seed.and_then(|(s_dir, s_fp, seed)| {
                (s_dir.as_deref() == Some(dir) && s_fp == target_dns_fp).then_some(seed)
            });
            let saved_sel = mgr.active_selected_groups();
            let normalized_sel = default_selected_groups_for_config(&cfg, &saved_sel);

            let e = ProxyEngine::start_with_options(
                cfg,
                dir.to_path_buf(),
                PreconnectPolicy::Mobile,
                matched_seed,
                Some(normalized_sel),
            )
            .await
            .map_err(|e| redact_sensitive_text(&format!("ProxyEngine start failed: {e}")))?;
            e.attach_profile_manager(mgr);
            e
        } else {
            let mut cfg = if yaml_str.trim().is_empty() {
                ClashConfig::from_yaml_str(&ClashConfig::default_starter_yaml())
                    .map_err(|e| format!("starter yaml error: {e}"))?
            } else {
                ClashConfig::from_yaml_str(yaml_str)
                    .map_err(|e| redact_sensitive_text(&format!("invalid YAML profile: {e}")))?
            };
            enforce_android_local_only_config(&mut cfg);
            cfg.tun.enable = true;
            cfg.tun.auto_route = false;
            cfg.tun.dns_hijack = true;
            cfg.tun.ipv6 = enable_ipv6;
            cfg.dns.ipv6 = enable_ipv6;
            if cfg.secret.as_ref().is_none_or(|s| s.trim().is_empty()) {
                cfg.secret = Some(ephemeral_secret.clone());
            }
            let target_dns_fp = dns_config_fingerprint(&cfg);
            let e = ProxyEngine::start(cfg)
                .await
                .map_err(|e| redact_sensitive_text(&format!("ProxyEngine start failed: {e}")))?;
            e.set_preconnect_policy(PreconnectPolicy::Mobile);
            if let Some((s_dir, s_fp, seed)) = offline_dns_seed
                && s_dir.is_none()
                && s_fp == target_dns_fp
            {
                e.router().dns().seed_positive_proxy_cache(seed);
                e.trigger_preconnect();
            }
            e
        };

        Ok::<_, String>(eng)
    });

    let engine = match startup_res {
        Ok(eng) => eng,
        Err(err) => {
            clear_global_socket_protector();
            rt.shutdown_timeout(Duration::from_millis(250));
            // `owned_tun_fd` drops here via RAII -> `close(fd)` guaranteed!
            return Err(redact_sensitive_text(&err));
        }
    };

    if STOP_GENERATION.load(Ordering::Acquire) != start_gen {
        engine.shutdown();
        clear_global_socket_protector();
        rt.shutdown_timeout(Duration::from_millis(250));
        // `owned_tun_fd` drops here via RAII -> `close(fd)` guaranteed!
        return Err("VPN startup cancelled by concurrent stop request".to_string());
    }

    seed_delays_into_router(&engine.router());
    if ANDROID_DEBUG_LOGGING.load(Ordering::Acquire) {
        engine.hub().set_debug_mode(true);
    }

    // 2. Attach Android's established `VpnService` `OwnedFd` to `VirtualTunHandle`
    #[cfg(unix)]
    let fd_bridge = if let Some(tun_owned) = owned_tun_fd {
        let Some(vtun) = engine.take_virtual_tun_handle() else {
            drop(tun_owned);
            engine.shutdown();
            clear_global_socket_protector();
            rt.shutdown_timeout(Duration::from_millis(250));
            return Err("virtual smoltcp handle missing for Android VPN fd".to_string());
        };
        match UnixPacketFdBridge::attach_owned_fd(tun_owned, vtun) {
            Ok(b) => Some(b),
            Err(e) => {
                // `tun_owned` was already consumed and closed by `attach_owned_fd`!
                engine.shutdown();
                clear_global_socket_protector();
                rt.shutdown_timeout(Duration::from_millis(250));
                return Err(format!("failed attaching Android VpnService fd: {e}"));
            }
        }
    } else {
        None
    };

    let mixed_port = engine.mixed_addr().port();
    let dns_listen = engine.dns_addr().map(|a| a.to_string());
    let eff = engine.router().effective_primary_outbound();
    let probe_handle = rt.handle().clone();
    let probe_engine = Arc::clone(&engine);

    let candidate = AndroidVpnRuntime {
        runtime: Arc::new(ManagedRuntime::new(rt)),
        engine,
        #[cfg(unix)]
        fd_bridge,
        protector,
        network_transitions: AtomicU64::new(0),
        last_network_handle: AtomicI64::new(0),
        has_network_baseline: AtomicBool::new(false),
        is_wifi: AtomicBool::new(true),
        has_ipv6: AtomicBool::new(true),
        dns_error_window: Mutex::new(DnsErrorRollingWindow::new()),
    };

    let cancelled = {
        let mut guard = ANDROID_RUNTIME.lock();
        if STOP_GENERATION.load(Ordering::Acquire) != start_gen {
            Some(candidate)
        } else {
            *guard = Some(candidate);
            None
        }
    };
    if let Some(aborted) = cancelled {
        shutdown_runtime_outside_lock(aborted);
        return Err("VPN startup cancelled by concurrent stop request".to_string());
    }

    if !is_demo {
        maybe_spawn_active_leaf_delay_probe(
            &probe_handle,
            &probe_engine,
            Some(STALE_ACTIVE_DELAY_MAX_AGE_MS),
        );
    }

    Ok(serde_json::json!({
        "ok": true,
        "apiUrl": "",
        "apiPort": 0,
        "mixedPort": mixed_port,
        "dnsListen": dns_listen,
        "effectiveOutbound": eff.effective_outbound,
        "effectiveProtocol": eff.effective_protocol,
    }))
}

/// Pure-Rust core implementation of `nativeStopVpn` (used by user stop, `onRevoke()`, and `onDestroy()`).
pub fn stop_android_vpn_core() -> bool {
    STOP_GENERATION.fetch_add(1, Ordering::AcqRel);
    clear_android_exit_ip_cache();
    let _lifecycle_guard = LIFECYCLE_LOCK.lock();
    let prev = ANDROID_RUNTIME.lock().take();
    if let Some(rt) = prev {
        shutdown_runtime_outside_lock(rt);
        true
    } else {
        false
    }
}

/// Pure-Rust core implementation of `nativeNotifyNetworkChanged`.
pub fn notify_android_network_changed_core(
    network_handle: i64,
    is_wifi: bool,
) -> Option<NetworkChangeReport> {
    notify_android_network_changed_with_caps_core(network_handle, is_wifi, true)
}

/// Pure-Rust core implementation of `nativeNotifyNetworkChangedWithCaps`.
pub fn notify_android_network_changed_with_caps_core(
    network_handle: i64,
    is_wifi: bool,
    has_ipv6: bool,
) -> Option<NetworkChangeReport> {
    proxy_core::platform::socket_protect::set_os_underlying_ipv6_available(
        if network_handle == 0 {
            None
        } else {
            Some(has_ipv6)
        },
    );

    enum HandoffState {
        Offline,
        NoChange,
        Ipv6Gained(Arc<ProxyEngine>),
        Changed(Arc<ProxyEngine>, i64),
    }

    let state = {
        let guard = ANDROID_RUNTIME.lock();
        if let Some(rt) = guard.as_ref() {
            let mut reset_dns_window = false;
            let next_state = if network_handle == 0 {
                let prev_handle = rt.last_network_handle.swap(0, Ordering::AcqRel);
                rt.is_wifi.store(false, Ordering::Release);
                rt.has_ipv6.store(false, Ordering::Release);
                if prev_handle != 0 {
                    reset_dns_window = true;
                    HandoffState::Changed(Arc::clone(&rt.engine), prev_handle)
                } else {
                    HandoffState::NoChange
                }
            } else {
                let had_baseline = rt.has_network_baseline.swap(true, Ordering::AcqRel);
                let prev_handle = rt
                    .last_network_handle
                    .swap(network_handle, Ordering::AcqRel);
                let prev_wifi = rt.is_wifi.swap(is_wifi, Ordering::AcqRel);
                let prev_ipv6 = rt.has_ipv6.swap(has_ipv6, Ordering::AcqRel);
                if !had_baseline {
                    HandoffState::NoChange
                } else if prev_handle != network_handle || prev_wifi != is_wifi {
                    rt.network_transitions.fetch_add(1, Ordering::Relaxed);
                    reset_dns_window = true;
                    HandoffState::Changed(Arc::clone(&rt.engine), prev_handle)
                } else if prev_ipv6 && !has_ipv6 {
                    reset_dns_window = true;
                    HandoffState::Changed(Arc::clone(&rt.engine), prev_handle)
                } else if !prev_ipv6 && has_ipv6 {
                    HandoffState::Ipv6Gained(Arc::clone(&rt.engine))
                } else {
                    HandoffState::NoChange
                }
            };
            if reset_dns_window {
                let dns_errors = rt
                    .engine
                    .router()
                    .dns()
                    .telemetry_snapshot()
                    .upstream_errors;
                rt.dns_error_window.lock().reset_window_baseline(dns_errors);
            }
            next_state
        } else {
            HandoffState::Offline
        }
    };

    match state {
        HandoffState::Offline => {
            clear_offline_router_cache();
            clear_android_exit_ip_cache();
            proxy_core::dns::upstream::clear_dns_upstream_pools();
            None
        }
        HandoffState::NoChange => Some(NetworkChangeReport {
            closed_active_connections: 0,
            reset_udp_nat_sessions: 0,
            evicted_tls_sessions: 0,
            dns_cache_flushed: false,
        }),
        HandoffState::Ipv6Gained(engine) => {
            engine.router().dns().flush_cache();
            proxy_core::dns::upstream::clear_dns_upstream_pools();
            engine.hub().push_log(
                "info",
                format!(
                    "Android link gained global IPv6 (handle {network_handle}, wifi={is_wifi}): flushed single-stack DNS cache"
                ),
            );
            Some(NetworkChangeReport {
                closed_active_connections: 0,
                reset_udp_nat_sessions: 0,
                evicted_tls_sessions: 0,
                dns_cache_flushed: true,
            })
        }
        HandoffState::Changed(engine, prev_handle) => {
            clear_android_exit_ip_cache();
            let report = engine.notify_network_change();
            engine.hub().push_log(
                "info",
                format!(
                    "Android network handoff (handle {prev_handle} -> {network_handle}, wifi={is_wifi}, ipv6={has_ipv6}): closed_tcp={}, reset_udp_nat={}, evicted_tls_pool={}",
                    report.closed_active_connections,
                    report.reset_udp_nat_sessions,
                    report.evicted_tls_sessions
                ),
            );
            Some(report)
        }
    }
}

/// Pure-Rust core status snapshot for `nativeGetStatusJson` and lifecycle tests.
pub fn android_status_json_core() -> serde_json::Value {
    let guard = ANDROID_RUNTIME.lock();
    if let Some(rt) = guard.as_ref() {
        let (up_rate, down_rate) = rt
            .engine
            .hub()
            .latest_traffic_point()
            .map(|p| (p.up, p.down))
            .unwrap_or((0, 0));
        let (up_total, down_total) = rt.engine.hub().totals();
        #[cfg(unix)]
        let (rx_pkts, tx_pkts, tx_write_drops, tun_alive, tun_last_error) = rt
            .fd_bridge
            .as_ref()
            .map(|b| {
                (
                    b.rx_packets(),
                    b.tx_packets(),
                    b.tx_write_drops(),
                    b.is_rx_alive(),
                    b.last_rx_error(),
                )
            })
            .unwrap_or((0, 0, 0, false, None));
        #[cfg(not(unix))]
        let (rx_pkts, tx_pkts, tx_write_drops, tun_alive, tun_last_error) =
            (0u64, 0u64, 0u64, false, None::<String>);
        let router = rt.engine.router();
        let eff = router.effective_primary_outbound();
        let active_delay = router.delays().latest_delay(&eff.effective_outbound);
        let passive = rt.engine.passive_health_snapshot();
        let dns_snap = router.dns().telemetry_snapshot();
        let now_sec = proxy_core::tracker::TelemetryHub::now_ms() / 1000;
        let recent_dns_failures = rt
            .dns_error_window
            .lock()
            .record_and_recent_total(now_sec, dns_snap.upstream_errors);
        let protect_failures = rt.protector.fail_count();
        let last_network_handle = rt.last_network_handle.load(Ordering::Acquire);

        let passive_health = serde_json::json!({
            "windowSecs": passive.window_secs,
            "directAttempts": passive.direct_attempts,
            "directFailures": passive.direct_failures,
            "proxyAttempts": passive.proxy_attempts,
            "proxyFailures": passive.proxy_failures,
            "consecutiveProxyFailures": passive.consecutive_proxy_failures,
            "consecutiveDirectFailures": passive.consecutive_direct_failures,
            "lastProxySuccessUnixMs": passive.last_proxy_success_unix_ms,
            "lastDirectSuccessUnixMs": passive.last_direct_success_unix_ms,
            "dnsQueries": dns_snap.total_queries,
            "dnsErrors": dns_snap.upstream_errors,
            "recentDnsFailures": recent_dns_failures,
        });

        let mut payload = serde_json::json!({
            "running": true,
            "demoActive": rt.engine.demo_info().enabled,
            "mode": router.mode().as_str(),
            "routerEpoch": router.epoch(),
            "delaysRevision": router.delays().revision(),
            "effectiveOutbound": eff.effective_outbound,
            "effectiveProtocol": eff.effective_protocol,
            "effectiveDelayMs": active_delay,
            "apiUrl": "",
            "apiPort": 0,
            "mixedPort": rt.engine.mixed_addr().port(),
            "upRate": up_rate,
            "downRate": down_rate,
            "upTotal": up_total,
            "downTotal": down_total,
            "rssBytes": read_process_rss_bytes(),
            "activeConnections": rt.engine.hub().active_connection_count(),
            "fakeIpEntries": router.dns().entry_count(),
            "protectedSockets": rt.protector.tcp_count() + rt.protector.udp_count(),
            "protectFailures": protect_failures,
            "tunAlive": tun_alive,
            "tunLastError": tun_last_error,
            "tunRxPackets": rx_pkts,
            "tunTxPackets": tx_pkts,
            "txWriteDrops": tx_write_drops,
            "lastNetworkHandle": last_network_handle,
            "networkTransitions": rt.network_transitions.load(Ordering::Relaxed),
            "isWifi": rt.is_wifi.load(Ordering::Acquire),
            "hasIpv6": rt.has_ipv6.load(Ordering::Acquire),
            "passiveHealth": passive_health,
        });
        if let Some(ref err) = tun_last_error
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert(
                "lastRxError".to_string(),
                serde_json::Value::String(err.clone()),
            );
        }
        payload
    } else {
        serde_json::json!({
            "running": false,
            "tunAlive": false,
            "tunLastError": serde_json::Value::Null,
            "lastNetworkHandle": 0,
            "txWriteDrops": 0,
            "protectFailures": 0,
        })
    }
}

fn build_android_mutation_json(
    mgr: &ProfileManager,
    report: &NodeMutationReport,
    vpn_running: bool,
    live_eff: Option<EffectiveOutboundSummary>,
) -> serde_json::Value {
    build_android_mutation_json_with_mode(mgr, report, vpn_running, live_eff, None)
}

fn build_android_mutation_json_with_mode(
    mgr: &ProfileManager,
    report: &NodeMutationReport,
    vpn_running: bool,
    live_eff: Option<EffectiveOutboundSummary>,
    compat_mode: Option<RunMode>,
) -> serde_json::Value {
    let redacted_nodes = mgr.list_active_nodes_redacted().unwrap_or_default();
    let state_dir = mgr.state_dir();
    record_state_dir(&state_dir);
    let eff = live_eff.unwrap_or_else(|| {
        compute_offline_effective_summary(&report.config, &report.selected_groups, Some(&state_dir))
    });
    let primary_grp = primary_selector_group_name(&report.config);
    let eff_mode = compat_mode.unwrap_or(report.config.mode);
    let rule_sanitization_json = report
        .rule_sanitization
        .as_ref()
        .map(|r| build_rule_sanitization_json(r, eff_mode));
    let compatibility_report_json = report
        .compatibility_report
        .as_ref()
        .map(|c| build_compatibility_report_json(c, eff_mode));
    serde_json::json!({
        "ok": true,
        "vpnRunning": vpn_running,
        "demoActive": false,
        "demo_mode": false,
        "activeProfileId": mgr.active_profile_id(),
        "inputKind": report.input_kind,
        "count": report.added_nodes.len(),
        "addedNodes": report.added_nodes,
        "updatedNode": report.updated_node,
        "removedNodes": report.removed_nodes,
        "skippedDuplicates": report.skipped_duplicates,
        "skippedUnsupported": report.skipped_unsupported,
        "ruleSanitization": rule_sanitization_json,
        "compatibilityReport": compatibility_report_json,
        "totalNodes": report.total_nodes,
        "primaryGroup": primary_grp,
        "selectedGroups": report.selected_groups,
        "effectiveOutbound": eff.effective_outbound,
        "effectiveProtocol": eff.effective_protocol,
        "nodes": redacted_nodes,
    })
}

/// Offline + Live unified snapshot of saved nodes, groups, routing preset, rules, GeoData, delays,
/// active profile, and effective outbound.
pub fn android_node_manager_snapshot_core(state_dir: &Path) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    if let Some((_, engine)) = live_runtime_and_engine() {
        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let demo_active = engine.demo_info().enabled;
        let cfg = engine.config_snapshot();
        let same_state_dir = engine.state_dir() == state_dir;
        let (nodes, routing): (Vec<ProxyNodeConfig>, _) = if demo_active || same_state_dir {
            let redacted = cfg
                .proxies
                .iter()
                .map(ProxyNodeConfig::redacted_clone)
                .collect();
            let route_snap = if demo_active {
                mgr.routing_snapshot().ok()
            } else {
                Some(mgr.routing_snapshot_for_config(&cfg))
            };
            (redacted, route_snap)
        } else {
            let (disk_cfg, _) = mgr
                .load_active_config()
                .map_err(|e| redact_sensitive_text(&e.to_string()))?;
            let redacted = disk_cfg
                .proxies
                .iter()
                .map(ProxyNodeConfig::redacted_clone)
                .collect();
            let route_snap = Some(mgr.routing_snapshot_for_config(&disk_cfg));
            (redacted, route_snap)
        };
        let router = engine.router();
        sync_delays_from_router(&router);
        let eff = router.effective_primary_outbound();
        let groups = build_ordered_groups_json(&cfg, &router);
        let delays = collect_delays_map_from_router(&router);
        let rules = router.rules_snapshot();
        let geodata = engine.geodata_status();
        return Ok(serde_json::json!({
            "ok": true,
            "vpnRunning": true,
            "demoActive": demo_active,
            "demo_mode": demo_active,
            "routerEpoch": router.epoch(),
            "delaysRevision": router.delays().revision(),
            "activeProfileId": mgr.active_profile_id(),
            "mode": router.mode().as_str(),
            "primaryGroup": primary_selector_group_name(&cfg),
            "selectedGroups": router.manual_selections_snapshot(),
            "effectiveOutbound": eff.effective_outbound,
            "effectiveProtocol": eff.effective_protocol,
            "nodes": nodes,
            "groups": groups,
            "delays": delays,
            "rules": rules,
            "routing": routing,
            "geodata": geodata,
        }));
    }

    let mgr = ProfileManager::open_or_init(state_dir)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let (cfg, _) = mgr
        .load_active_config()
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let saved_sel = mgr.active_selected_groups();
    let normalized_sel = default_selected_groups_for_config(&cfg, &saved_sel);
    let nodes: Vec<ProxyNodeConfig> = cfg
        .proxies
        .iter()
        .map(ProxyNodeConfig::redacted_clone)
        .collect();
    let routing = Some(mgr.routing_snapshot_for_config(&cfg));

    let (eff, groups, delays, rules, geodata) =
        match get_or_build_offline_router(&cfg, &normalized_sel, Some(state_dir)) {
            Ok((router, geo, _)) => {
                let eff = router.effective_primary_outbound();
                let groups = build_ordered_groups_json(&cfg, &router);
                let delays = collect_delays_map_from_router(&router);
                let rules = router.rules_snapshot();
                (eff, groups, delays, rules, geo)
            }
            Err(_) => {
                let gm = GeoDataManager::new(state_dir, Vec::new());
                (
                    compute_offline_effective_summary(&cfg, &normalized_sel, Some(state_dir)),
                    Vec::new(),
                    OFFLINE_DELAY_CACHE.lock().clone(),
                    Vec::new(),
                    gm.status(),
                )
            }
        };

    Ok(serde_json::json!({
        "ok": true,
        "vpnRunning": false,
        "demoActive": false,
        "demo_mode": false,
        "routerEpoch": 0,
        "delaysRevision": 0,
        "activeProfileId": mgr.active_profile_id(),
        "mode": cfg.mode.as_str(),
        "primaryGroup": primary_selector_group_name(&cfg),
        "selectedGroups": normalized_sel,
        "effectiveOutbound": eff.effective_outbound,
        "effectiveProtocol": eff.effective_protocol,
        "nodes": nodes,
        "groups": groups,
        "delays": delays,
        "rules": rules,
        "routing": routing,
        "geodata": geodata,
    }))
}

/// Offline + Live unified import for `ss://`, `vless://`, `anytls://`, Base64 subscriptions,
/// Clash YAML, `clash://install-config?url=...`, and `https://` subscription URLs.
pub fn android_import_unified_core(
    state_dir: &Path,
    raw_input: &str,
    deduplicate: bool,
    auto_select: bool,
) -> Result<serde_json::Value, String> {
    android_import_unified_with_strict_core(state_dir, raw_input, deduplicate, auto_select, false)
}

/// Offline + Live 2-phase transactional unified import with opt-in `strict_compat` enforcement
/// and pre-commit Android local-only sanitization.
pub fn android_import_unified_with_strict_core(
    state_dir: &Path,
    raw_input: &str,
    deduplicate: bool,
    auto_select: bool,
    strict_compat: bool,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    let (kind, normalized) =
        classify_import_input(raw_input).map_err(|e| redact_sensitive_text(&e.to_string()))?;

    if let Some((runtime, engine)) = live_runtime_and_engine() {
        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let eng_state_dir = engine_state_dir_opt(&engine);
        let prev_snap = mgr.snapshot();
        let prev_active_id = prev_snap.active_profile_id;
        let prev_active_was_empty = prev_snap
            .profiles
            .iter()
            .find(|p| p.id == prev_active_id)
            .is_some_and(|p| p.proxy_count == 0);
        let prev_ids: HashSet<String> = prev_snap.profiles.into_iter().map(|p| p.id).collect();

        let (report, imported_profile_id, imported_mode) = match kind {
            ImportInputKind::HttpsSubscriptionUrl => {
                let sub_name = derive_subscription_profile_name(raw_input, &normalized);
                let should_activate = auto_select || prev_active_was_empty;
                let mut prepared = runtime
                    .block_on(mgr.prepare_create_profile(
                        CreateProfileSpec {
                            name: sub_name,
                            yaml: None,
                            uris: None,
                            subscription_url: Some(normalized.clone()),
                            auto_update_interval_secs: Some(3600),
                            activate: should_activate,
                            strict_compat,
                        },
                        eng_state_dir.as_deref(),
                        None,
                    ))
                    .map_err(|e| {
                        redact_sensitive_text(&e.to_string())
                            .replace(&normalized, "***REDACTED_URL***")
                    })?;

                sanitize_android_prepared_yaml(&mut prepared.config, &mut prepared.yaml)?;

                let prev_live_snap = engine.config_snapshot();
                let prev_live_sel = engine.router().manual_selections_snapshot();
                if should_activate {
                    runtime
                        .block_on(engine.activate_profile_config_with_selections(
                            prepared.config.clone(),
                            Some(&prepared.meta.selected_groups),
                        ))
                        .map_err(|e| {
                            redact_sensitive_text(&e.to_string())
                                .replace(&normalized, "***REDACTED_URL***")
                        })?;
                }

                let imported_id = prepared.profile_id.clone();
                let created_cfg = prepared.config.clone();
                let compat = prepared.compatibility_report.clone();
                let rule_sanitization = prepared.rule_sanitization.clone();
                let created_mode = created_cfg.mode;
                let committed_meta = match mgr.commit_prepared_create(prepared) {
                    Ok(m) => m,
                    Err(err) => {
                        if should_activate {
                            let _ =
                                runtime.block_on(engine.activate_profile_config_with_selections(
                                    prev_live_snap,
                                    Some(&prev_live_sel),
                                ));
                        }
                        return Err(redact_sensitive_text(&err.to_string())
                            .replace(&normalized, "***REDACTED_URL***"));
                    }
                };

                let skipped_unsupported = compat.skipped_proxies.clone();
                let (added_nodes, report_cfg, selected_groups) = if should_activate {
                    let added: Vec<String> = created_cfg
                        .proxies
                        .iter()
                        .map(|n| n.name().to_string())
                        .collect();
                    (added, created_cfg, committed_meta.selected_groups)
                } else {
                    let added: Vec<String> = created_cfg
                        .proxies
                        .iter()
                        .map(|n| n.name().to_string())
                        .collect();
                    let active_cfg = mgr
                        .load_active_config()
                        .map(|(c, _)| c)
                        .unwrap_or(created_cfg);
                    let active_sel = mgr.active_selected_groups();
                    (added, active_cfg, active_sel)
                };
                let total_nodes = report_cfg.proxies.len();
                let rep = NodeMutationReport {
                    input_kind: Some(ImportInputKind::HttpsSubscriptionUrl),
                    added_nodes,
                    updated_node: None,
                    removed_nodes: Vec::new(),
                    skipped_duplicates: 0,
                    skipped_unsupported,
                    rule_sanitization,
                    compatibility_report: Some(compat),
                    total_nodes,
                    selected_groups,
                    config: report_cfg,
                };
                (rep, imported_id, created_mode)
            }
            ImportInputKind::ClashYaml => {
                let sanitized_yaml = sanitize_yaml_dns_listen_for_android(&normalized);
                let mut rep = runtime
                    .block_on(import_unified_transactional(
                        &engine,
                        &mgr,
                        sanitized_yaml.as_ref(),
                        None,
                        deduplicate,
                        auto_select,
                        None,
                        strict_compat,
                    ))
                    .map_err(|e| redact_sensitive_text(&e.to_string()))?;
                enforce_android_local_only_config(&mut rep.config);
                let after_snap = mgr.snapshot();
                let imported_id = after_snap
                    .profiles
                    .iter()
                    .find(|p| !prev_ids.contains(&p.id))
                    .map(|p| p.id.clone())
                    .unwrap_or_else(|| after_snap.active_profile_id.clone());
                let imported_mode = if imported_id == after_snap.active_profile_id {
                    rep.config.mode
                } else {
                    mgr.load_profile_config_by_id(&imported_id)
                        .map(|c| c.mode)
                        .unwrap_or(rep.config.mode)
                };
                (rep, imported_id, imported_mode)
            }
            ImportInputKind::ShareUris | ImportInputKind::Base64UriList => {
                let mut rep = runtime
                    .block_on(import_unified_transactional(
                        &engine,
                        &mgr,
                        raw_input,
                        None,
                        deduplicate,
                        auto_select,
                        None,
                        strict_compat,
                    ))
                    .map_err(|e| redact_sensitive_text(&e.to_string()))?;
                enforce_android_local_only_config(&mut rep.config);
                let imported_id = mgr.active_profile_id();
                let imported_mode = rep.config.mode;
                (rep, imported_id, imported_mode)
            }
        };

        let eff = engine.router().effective_primary_outbound();
        engine.hub().push_log(
            "info",
            format!(
                "Imported {} node(s) ({} skipped duplicate, {} skipped unsupported), active outbound: {} ({})",
                report.added_nodes.len(),
                report.skipped_duplicates,
                report.skipped_unsupported.len(),
                eff.effective_outbound,
                eff.effective_protocol
            ),
        );
        if let Some(ref compat) = report.compatibility_report
            && let Some(warn_msg) = compat.warning_summary(imported_mode)
        {
            engine.hub().push_log("warn", warn_msg);
        } else if let Some(ref rule_rep) = report.rule_sanitization
            && let Some(warn_msg) = rule_rep.warning_summary(imported_mode)
        {
            engine.hub().push_log("warn", warn_msg);
        }

        let mut out = build_android_mutation_json_with_mode(
            &mgr,
            &report,
            true,
            Some(eff),
            Some(imported_mode),
        );
        if let Some(obj) = out.as_object_mut() {
            obj.insert(
                "importedProfileId".to_string(),
                serde_json::Value::String(imported_profile_id),
            );
        }
        return Ok(out);
    }

    let _offline_guard = OFFLINE_PROFILE_LOCK.lock();
    let mgr = ProfileManager::open_or_init(state_dir)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let prev_snap = mgr.snapshot();
    let prev_active_id = prev_snap.active_profile_id;
    let prev_active_was_empty = prev_snap
        .profiles
        .iter()
        .find(|p| p.id == prev_active_id)
        .is_some_and(|p| p.proxy_count == 0);
    let prev_ids: HashSet<String> = prev_snap.profiles.into_iter().map(|p| p.id).collect();
    let temp_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Tokio init failed: {e}"))?;

    let (report, imported_profile_id, imported_mode) = match kind {
        ImportInputKind::HttpsSubscriptionUrl => {
            let sub_name = derive_subscription_profile_name(raw_input, &normalized);
            let should_activate = auto_select || prev_active_was_empty;
            let mut prepared = temp_rt
                .block_on(mgr.prepare_create_profile(
                    CreateProfileSpec {
                        name: sub_name,
                        yaml: None,
                        uris: None,
                        subscription_url: Some(normalized.clone()),
                        auto_update_interval_secs: Some(3600),
                        activate: should_activate,
                        strict_compat,
                    },
                    Some(state_dir),
                    None,
                ))
                .map_err(|e| {
                    redact_sensitive_text(&e.to_string()).replace(&normalized, "***REDACTED_URL***")
                })?;

            sanitize_android_prepared_yaml(&mut prepared.config, &mut prepared.yaml)?;

            let imported_id = prepared.profile_id.clone();
            let created_cfg = prepared.config.clone();
            let compat = prepared.compatibility_report.clone();
            let rule_sanitization = prepared.rule_sanitization.clone();
            let created_mode = created_cfg.mode;
            let committed_meta = mgr.commit_prepared_create(prepared).map_err(|e| {
                redact_sensitive_text(&e.to_string()).replace(&normalized, "***REDACTED_URL***")
            })?;

            let skipped_unsupported = compat.skipped_proxies.clone();
            let (added_nodes, report_cfg, selected_groups) = if should_activate {
                let added: Vec<String> = created_cfg
                    .proxies
                    .iter()
                    .map(|n| n.name().to_string())
                    .collect();
                (added, created_cfg, committed_meta.selected_groups)
            } else {
                let added: Vec<String> = created_cfg
                    .proxies
                    .iter()
                    .map(|n| n.name().to_string())
                    .collect();
                let active_cfg = mgr
                    .load_active_config()
                    .map(|(c, _)| c)
                    .unwrap_or(created_cfg);
                let active_sel = mgr.active_selected_groups();
                (added, active_cfg, active_sel)
            };
            let total_nodes = report_cfg.proxies.len();
            let rep = NodeMutationReport {
                input_kind: Some(ImportInputKind::HttpsSubscriptionUrl),
                added_nodes,
                updated_node: None,
                removed_nodes: Vec::new(),
                skipped_duplicates: 0,
                skipped_unsupported,
                rule_sanitization,
                compatibility_report: Some(compat),
                total_nodes,
                selected_groups,
                config: report_cfg,
            };
            (rep, imported_id, created_mode)
        }
        ImportInputKind::ClashYaml => {
            let sanitized_yaml = sanitize_yaml_dns_listen_for_android(&normalized);
            let mut rep = temp_rt
                .block_on(mgr.import_unified_input_with_compat(
                    sanitized_yaml.as_ref(),
                    None,
                    deduplicate,
                    auto_select,
                    None,
                    strict_compat,
                ))
                .map_err(|e| redact_sensitive_text(&e.to_string()))?;
            enforce_android_local_only_config(&mut rep.config);
            let after_snap = mgr.snapshot();
            let imported_id = after_snap
                .profiles
                .iter()
                .find(|p| !prev_ids.contains(&p.id))
                .map(|p| p.id.clone())
                .unwrap_or_else(|| after_snap.active_profile_id.clone());
            let imported_mode = if imported_id == after_snap.active_profile_id {
                rep.config.mode
            } else {
                mgr.load_profile_config_by_id(&imported_id)
                    .map(|c| c.mode)
                    .unwrap_or(rep.config.mode)
            };
            (rep, imported_id, imported_mode)
        }
        ImportInputKind::ShareUris | ImportInputKind::Base64UriList => {
            let mut rep = temp_rt
                .block_on(mgr.import_unified_input_with_compat(
                    raw_input,
                    None,
                    deduplicate,
                    auto_select,
                    None,
                    strict_compat,
                ))
                .map_err(|e| redact_sensitive_text(&e.to_string()))?;
            if needs_local_only_sanitization(&rep.config) {
                enforce_android_local_only_config(&mut rep.config);
                let _ = mgr.persist_active_yaml(&rep.config, None, None);
            } else {
                enforce_android_local_only_config(&mut rep.config);
            }
            let imported_id = mgr.active_profile_id();
            let imported_mode = rep.config.mode;
            (rep, imported_id, imported_mode)
        }
    };

    clear_offline_router_cache();
    let offline_eff = if mgr.active_profile_id() != imported_profile_id {
        mgr.load_active_config().ok().map(|(active_cfg, _)| {
            let sel = mgr.active_selected_groups();
            compute_offline_effective_summary(&active_cfg, &sel, Some(state_dir))
        })
    } else {
        None
    };
    let mut out = build_android_mutation_json_with_mode(
        &mgr,
        &report,
        false,
        offline_eff,
        Some(imported_mode),
    );
    if let Some(obj) = out.as_object_mut() {
        obj.insert(
            "importedProfileId".to_string(),
            serde_json::Value::String(imported_profile_id),
        );
    }
    Ok(out)
}

/// Offline + Live persistent proxy selection in any `Select` group (`PROXY`, `🚀 Proxy`, etc.).
pub fn android_select_proxy_persisted_core(
    state_dir: &Path,
    group_name: &str,
    proxy_name: &str,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    if let Some((_, engine)) = live_runtime_and_engine() {
        let _ = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        engine
            .select_group_and_persist(group_name, proxy_name)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        return android_node_manager_snapshot_core(state_dir);
    }

    {
        let _offline_guard = OFFLINE_PROFILE_LOCK.lock();
        let mgr = ProfileManager::open_or_init(state_dir)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        mgr.save_group_selection(group_name, proxy_name)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    }
    android_node_manager_snapshot_core(state_dir)
}

/// Offline + Live create / edit / rename of a concrete proxy node.
pub fn android_upsert_node_core(
    state_dir: &Path,
    original_name: Option<&str>,
    node_json: &str,
    auto_select: bool,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    let node: ProxyNodeConfig = serde_json::from_str(node_json)
        .map_err(|e| redact_sensitive_text(&format!("invalid node JSON: {e}")))?;

    if let Some((runtime, engine)) = live_runtime_and_engine() {
        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let report = runtime
            .block_on(engine.upsert_node_live(original_name, node, auto_select))
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let eff = engine.router().effective_primary_outbound();
        return Ok(build_android_mutation_json(&mgr, &report, true, Some(eff)));
    }

    let _offline_guard = OFFLINE_PROFILE_LOCK.lock();
    let mgr = ProfileManager::open_or_init(state_dir)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let report = mgr
        .upsert_node_in_active(original_name, node, auto_select)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    clear_offline_router_cache();
    Ok(build_android_mutation_json(&mgr, &report, false, None))
}

/// Offline + Live clone / duplicate of an existing concrete proxy node into a new manual node
/// (preserving all unredacted credentials and attaching to the source node's proxy groups).
pub fn android_clone_node_core(
    state_dir: &Path,
    source_name: &str,
    new_name: Option<&str>,
    auto_select: bool,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    if let Some((runtime, engine)) = live_runtime_and_engine() {
        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let report = runtime
            .block_on(engine.clone_node_live(source_name, new_name, auto_select))
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let eff = engine.router().effective_primary_outbound();
        return Ok(build_android_mutation_json(&mgr, &report, true, Some(eff)));
    }

    let _offline_guard = OFFLINE_PROFILE_LOCK.lock();
    let mgr = ProfileManager::open_or_init(state_dir)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let report = mgr
        .clone_node_in_active(source_name, new_name, auto_select)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    clear_offline_router_cache();
    Ok(build_android_mutation_json(&mgr, &report, false, None))
}

/// Offline + Live atomic clone-and-edit of an existing concrete proxy node: inserts a new node
/// while restoring redacted credentials from `clone_from` without modifying `clone_from`.
pub fn android_upsert_node_from_clone_core(
    state_dir: &Path,
    clone_from: &str,
    node_json: &str,
    auto_select: bool,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    let node: ProxyNodeConfig = serde_json::from_str(node_json)
        .map_err(|e| redact_sensitive_text(&format!("invalid node JSON: {e}")))?;

    if let Some((runtime, engine)) = live_runtime_and_engine() {
        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let report = runtime
            .block_on(engine.upsert_node_from_clone_live(clone_from, node, auto_select))
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let eff = engine.router().effective_primary_outbound();
        return Ok(build_android_mutation_json(&mgr, &report, true, Some(eff)));
    }

    let _offline_guard = OFFLINE_PROFILE_LOCK.lock();
    let mgr = ProfileManager::open_or_init(state_dir)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let report = mgr
        .upsert_node_in_active_with_clone(None, Some(clone_from), node, auto_select)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    clear_offline_router_cache();
    Ok(build_android_mutation_json(&mgr, &report, false, None))
}

/// Offline + Live single-node export as Share URI + standalone Clash YAML (unredacted only when
/// `include_sensitive == true`, preserving strict error redaction on failure).
pub fn android_export_node_core(
    state_dir: &Path,
    node_name: &str,
    include_sensitive: bool,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    let exported = if let Some((_, engine)) = live_runtime_and_engine()
        && (engine.demo_info().enabled || engine.state_dir() == state_dir)
    {
        if !engine.demo_info().enabled {
            let _ = engine.ensure_profile_manager();
        }
        engine
            .export_active_node(node_name, include_sensitive)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?
    } else {
        let mgr = ProfileManager::open_or_init(state_dir)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        mgr.export_active_node(node_name, include_sensitive)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?
    };

    Ok(serde_json::json!({
        "ok": true,
        "name": exported.name,
        "protocol": exported.protocol,
        "uri": exported.uri,
        "yaml": exported.yaml,
        "redacted": exported.redacted,
    }))
}

/// Offline + Live deletion of a concrete proxy node.
pub fn android_delete_node_core(
    state_dir: &Path,
    target_name: &str,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    if let Some((runtime, engine)) = live_runtime_and_engine() {
        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let report = runtime
            .block_on(engine.delete_node_live(target_name))
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let eff = engine.router().effective_primary_outbound();
        return Ok(build_android_mutation_json(&mgr, &report, true, Some(eff)));
    }

    let _offline_guard = OFFLINE_PROFILE_LOCK.lock();
    let mgr = ProfileManager::open_or_init(state_dir)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let report = mgr
        .delete_node_from_active(target_name)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    Ok(build_android_mutation_json(&mgr, &report, false, None))
}

/// Offline + Live deduplication of saved proxy nodes.
pub fn android_deduplicate_nodes_core(state_dir: &Path) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    if let Some((runtime, engine)) = live_runtime_and_engine() {
        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let report = runtime
            .block_on(engine.deduplicate_nodes_live())
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let eff = engine.router().effective_primary_outbound();
        return Ok(build_android_mutation_json(&mgr, &report, true, Some(eff)));
    }

    let _offline_guard = OFFLINE_PROFILE_LOCK.lock();
    let mgr = ProfileManager::open_or_init(state_dir)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let report = mgr
        .deduplicate_active_nodes()
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    Ok(build_android_mutation_json(&mgr, &report, false, None))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeStartVpn<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    vpn_service: JObject<'local>,
    tun_fd: jint,
    yaml_config: JString<'local>,
    demo_mode: jboolean,
) -> jstring {
    ensure_tracing_initialized();

    #[cfg(unix)]
    let owned_tun_fd: Result<Option<OwnedFd>, String> = if tun_fd >= 0 {
        // SAFETY: `tun_fd >= 0` was detached by Kotlin `ParcelFileDescriptor.detachFd()`,
        // transferring exclusive ownership of the open kernel TUN file descriptor to Rust.
        Ok(Some(unsafe { OwnedFd::from_raw_fd(tun_fd) }))
    } else if tun_fd == -1 {
        Ok(None)
    } else {
        Err(format!("invalid negative Android TUN fd: {tun_fd}"))
    };

    #[cfg(not(unix))]
    let _ = tun_fd;

    jni_json_guarded(env, move |env| {
        #[cfg(unix)]
        let tun_raii = owned_tun_fd?;

        let yaml_str = jstring_to_rust(env, &yaml_config)?;
        let jvm = Arc::new(
            env.get_java_vm()
                .map_err(|e| format!("get_java_vm failed: {e}"))?,
        );
        let vpn_global = env.new_global_ref(&vpn_service).map_err(|e| {
            clear_pending_jni_exception(env);
            format!("new_global_ref(vpnService) failed: {e}")
        })?;

        let protector =
            build_android_socket_protector(env, Arc::clone(&jvm), &vpn_service, vpn_global)?;
        start_android_vpn_with_state_dir_and_jvm(
            #[cfg(unix)]
            tun_raii,
            None,
            &yaml_str,
            demo_mode == JNI_TRUE,
            true,
            protector,
            Some(jvm),
        )
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeStartVpnWithStateDir<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    vpn_service: JObject<'local>,
    tun_fd: jint,
    state_dir_jstr: JString<'local>,
    yaml_config: JString<'local>,
    demo_mode: jboolean,
    enable_ipv6: jboolean,
) -> jstring {
    ensure_tracing_initialized();

    // CRITICAL RAII STEP: Immediately claim ownership of detached `tun_fd >= 0` BEFORE any `?` return!
    #[cfg(unix)]
    let owned_tun_fd: Result<Option<OwnedFd>, String> = if tun_fd >= 0 {
        // SAFETY: `tun_fd >= 0` was detached by Kotlin `ParcelFileDescriptor.detachFd()`,
        // transferring exclusive ownership of the open kernel TUN file descriptor to Rust.
        Ok(Some(unsafe { OwnedFd::from_raw_fd(tun_fd) }))
    } else if tun_fd == -1 {
        Ok(None)
    } else {
        Err(format!("invalid negative Android TUN fd: {tun_fd}"))
    };

    #[cfg(not(unix))]
    let _ = tun_fd;

    let enable_ipv6 = enable_ipv6 != JNI_FALSE;

    jni_json_guarded(env, move |env| {
        #[cfg(unix)]
        let tun_raii = owned_tun_fd?;

        let state_dir_raw = jstring_to_rust(env, &state_dir_jstr)?;
        let yaml_str = jstring_to_rust(env, &yaml_config)?;
        let jvm = Arc::new(
            env.get_java_vm()
                .map_err(|e| format!("get_java_vm failed: {e}"))?,
        );
        let vpn_global = env.new_global_ref(&vpn_service).map_err(|e| {
            clear_pending_jni_exception(env);
            format!("new_global_ref(vpnService) failed: {e}")
        })?;

        let protector =
            build_android_socket_protector(env, Arc::clone(&jvm), &vpn_service, vpn_global)?;
        let opt_dir = if state_dir_raw.trim().is_empty() {
            None
        } else {
            Some(Path::new(state_dir_raw.trim()))
        };
        start_android_vpn_with_state_dir_and_jvm(
            #[cfg(unix)]
            tun_raii,
            opt_dir,
            &yaml_str,
            demo_mode == JNI_TRUE,
            enable_ipv6,
            protector,
            Some(jvm),
        )
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeStopVpn(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jboolean {
    jni_bool_guarded(stop_android_vpn_core)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeNotifyNetworkChanged(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    network_handle: jlong,
    is_wifi: jboolean,
) -> jboolean {
    jni_bool_guarded(|| {
        notify_android_network_changed_core(network_handle, is_wifi == JNI_TRUE).is_some()
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeNotifyNetworkChangedWithCaps(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    network_handle: jlong,
    is_wifi: jboolean,
    has_ipv6: jboolean,
) -> jboolean {
    jni_bool_guarded(|| {
        notify_android_network_changed_with_caps_core(
            network_handle,
            is_wifi == JNI_TRUE,
            has_ipv6 == JNI_TRUE,
        )
        .is_some()
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeGetStatusJson(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jstring {
    let out = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(android_status_json_core))
    {
        Ok(payload) => payload.to_string(),
        Err(_) => "{\"running\":false}".to_string(),
    };
    rust_to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeGetNodeManagerSnapshot<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
) -> jstring {
    ensure_tracing_initialized();
    jni_json_guarded(env, |env| {
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        android_node_manager_snapshot_core(Path::new(dir.trim()))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeImportUnifiedPayload<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    payload_jstr: JString<'local>,
    deduplicate: jboolean,
    auto_select: jboolean,
) -> jstring {
    ensure_tracing_initialized();
    jni_json_guarded(env, |env| {
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let payload = jstring_to_rust(env, &payload_jstr)?;
        android_import_unified_core(
            Path::new(dir.trim()),
            &payload,
            deduplicate == JNI_TRUE,
            auto_select == JNI_TRUE,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeImportUnifiedWithStrictJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    payload_jstr: JString<'local>,
    deduplicate: jboolean,
    auto_select: jboolean,
    strict_compat: jboolean,
) -> jstring {
    ensure_tracing_initialized();
    jni_json_guarded(env, |env| {
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let payload = jstring_to_rust(env, &payload_jstr)?;
        android_import_unified_with_strict_core(
            Path::new(dir.trim()),
            &payload,
            deduplicate == JNI_TRUE,
            auto_select == JNI_TRUE,
            strict_compat == JNI_TRUE,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeSelectProxyPersisted<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    group_name_jstr: JString<'local>,
    proxy_name_jstr: JString<'local>,
) -> jstring {
    ensure_tracing_initialized();
    jni_json_guarded(env, |env| {
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let grp = jstring_to_rust(env, &group_name_jstr)?;
        let prx = jstring_to_rust(env, &proxy_name_jstr)?;
        android_select_proxy_persisted_core(Path::new(dir.trim()), &grp, &prx)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeUpsertNodeJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    original_name_jstr: JString<'local>,
    node_json_jstr: JString<'local>,
    auto_select: jboolean,
) -> jstring {
    ensure_tracing_initialized();
    jni_json_guarded(env, |env| {
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let orig = jstring_to_rust(env, &original_name_jstr)?;
        let node_json = jstring_to_rust(env, &node_json_jstr)?;
        let orig_opt = if orig.trim().is_empty() {
            None
        } else {
            Some(orig.trim())
        };
        android_upsert_node_core(
            Path::new(dir.trim()),
            orig_opt,
            &node_json,
            auto_select == JNI_TRUE,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeCloneNodePersisted<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    source_name_jstr: JString<'local>,
    new_name_jstr: JString<'local>,
    auto_select: jboolean,
) -> jstring {
    ensure_tracing_initialized();
    jni_json_guarded(env, |env| {
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let source_name = jstring_to_rust(env, &source_name_jstr)?;
        let new_name = jstring_to_rust(env, &new_name_jstr)?;
        let new_name_opt = if new_name.trim().is_empty() {
            None
        } else {
            Some(new_name.trim())
        };
        android_clone_node_core(
            Path::new(dir.trim()),
            source_name.trim(),
            new_name_opt,
            auto_select == JNI_TRUE,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeUpsertNodeFromCloneJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    clone_from_jstr: JString<'local>,
    node_json_jstr: JString<'local>,
    auto_select: jboolean,
) -> jstring {
    ensure_tracing_initialized();
    jni_json_guarded(env, |env| {
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let clone_from = jstring_to_rust(env, &clone_from_jstr)?;
        let node_json = jstring_to_rust(env, &node_json_jstr)?;
        android_upsert_node_from_clone_core(
            Path::new(dir.trim()),
            clone_from.trim(),
            &node_json,
            auto_select == JNI_TRUE,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeExportNodeJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    node_name_jstr: JString<'local>,
    include_sensitive: jboolean,
) -> jstring {
    ensure_tracing_initialized();
    jni_json_guarded(env, |env| {
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let node_name = jstring_to_rust(env, &node_name_jstr)?;
        android_export_node_core(
            Path::new(dir.trim()),
            node_name.trim(),
            include_sensitive == JNI_TRUE,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeDeleteNodePersisted<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    node_name_jstr: JString<'local>,
) -> jstring {
    ensure_tracing_initialized();
    jni_json_guarded(env, |env| {
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let name = jstring_to_rust(env, &node_name_jstr)?;
        android_delete_node_core(Path::new(dir.trim()), &name)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeDeduplicateNodesPersisted<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
) -> jstring {
    ensure_tracing_initialized();
    jni_json_guarded(env, |env| {
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        android_deduplicate_nodes_core(Path::new(dir.trim()))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeSwitchMode<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    mode_str: JString<'local>,
) -> jboolean {
    jni_bool_env_guarded(env, |env| {
        let Ok(m_raw) = jstring_to_rust(env, &mode_str) else {
            return false;
        };
        let mode = match m_raw.trim().to_ascii_lowercase().as_str() {
            "global" => RunMode::Global,
            "direct" => RunMode::Direct,
            "rule" => RunMode::Rule,
            _ => return false,
        };
        if let Some((_, engine)) = live_runtime_and_engine() {
            engine.set_mode(mode);
            true
        } else {
            false
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeSelectProxy<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    group_name: JString<'local>,
    proxy_name: JString<'local>,
) -> jboolean {
    jni_bool_env_guarded(env, |env| {
        let (Ok(grp), Ok(prx)) = (
            jstring_to_rust(env, &group_name),
            jstring_to_rust(env, &proxy_name),
        ) else {
            return false;
        };
        let Some((_, engine)) = live_runtime_and_engine() else {
            return false;
        };
        engine.select_group_and_persist(&grp, &prx).is_ok()
    })
}

/// Pure-Rust core implementation of `nativeReloadConfig`, preserving Android virtual TUN
/// invariants (`tun.enable = true`, `tun.auto_route = false`, `tun.dns_hijack = true`, `dns.ipv6`).
pub fn android_reload_config_core(yaml: &str) -> Result<serde_json::Value, String> {
    let (runtime, engine) =
        live_runtime_and_engine().ok_or_else(|| "VPN engine is not running".to_string())?;
    let prev = engine.config_snapshot();
    let mut parsed = ClashConfig::from_yaml_str_unchecked(yaml)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    parsed.restore_redacted_from(&prev);
    enforce_android_local_only_config(&mut parsed);
    parsed.dns.ipv6 = prev.dns.ipv6;
    parsed.tun = prev.tun;
    parsed.tun.enable = true;
    parsed.tun.auto_route = false;
    parsed.tun.dns_hijack = true;
    if parsed.secret.as_ref().is_none_or(|s| s.trim().is_empty()) {
        parsed.secret = prev
            .secret
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| Some(generate_ephemeral_api_secret()));
    }
    let merged = parsed
        .to_yaml_string()
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    runtime
        .block_on(engine.reload_yaml(&merged))
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    Ok(serde_json::json!({ "ok": true }))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeReloadConfig<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    yaml_config: JString<'local>,
) -> jstring {
    jni_json_guarded(env, |env| {
        let yaml = jstring_to_rust(env, &yaml_config)?;
        android_reload_config_core(&yaml)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeImportUris<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    uris_payload: JString<'local>,
) -> jstring {
    jni_json_guarded(env, |env| {
        let raw = jstring_to_rust(env, &uris_payload)?;
        let (runtime, engine) =
            live_runtime_and_engine().ok_or_else(|| "VPN engine is not running".to_string())?;
        let nodes = runtime
            .block_on(engine.import_uris_live(&raw))
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        Ok(serde_json::json!({ "ok": true, "imported": nodes.len() }))
    })
}

pub fn android_flush_dns_core() -> bool {
    let offline_dir = OFFLINE_ROUTER_CACHE
        .lock()
        .as_ref()
        .and_then(|c| c.state_dir.clone());
    let cached_dir = LAST_KNOWN_STATE_DIR.lock().clone();
    clear_offline_router_cache();
    let mut removed_persisted = false;
    if let Some(ref dir) = offline_dir
        && !dir.as_os_str().is_empty()
        && std::fs::remove_file(dir.join("fake_ip_cache.json")).is_ok()
    {
        removed_persisted = true;
    }
    if let Some(ref dir) = cached_dir
        && !dir.as_os_str().is_empty()
        && offline_dir.as_ref() != Some(dir)
        && std::fs::remove_file(dir.join("fake_ip_cache.json")).is_ok()
    {
        removed_persisted = true;
    }
    proxy_core::dns::upstream::clear_dns_upstream_pools();
    if let Some((_, engine)) = live_runtime_and_engine() {
        engine.flush_dns();
        true
    } else {
        removed_persisted
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeFlushDns(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jboolean {
    jni_bool_guarded(android_flush_dns_core)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeExplainRule<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    target_jstr: JString<'local>,
    network_jstr: JString<'local>,
) -> jstring {
    jni_json_guarded(env, |env| {
        let target_raw = jstring_to_rust(env, &target_jstr)?;
        let net_raw = jstring_to_rust(env, &network_jstr)?;
        let _ = net_raw;
        let (runtime, engine) =
            live_runtime_and_engine().ok_or_else(|| "VPN engine is not running".to_string())?;
        let target = parse_explain_target(&target_raw)?;
        let router = engine.router();
        let decision = runtime.block_on(router.route_async(None, &target));
        Ok(serde_json::json!({
            "ok": true,
            "input": target_raw,
            "normalized_target": decision.target.to_string(),
            "restored_from_fake_ip": decision.restored_from_fake_ip.map(|ip| ip.to_string()),
            "mode": router.mode(),
            "rule_type": decision.rule_type,
            "rule_payload": decision.rule_payload,
            "chains": decision.chains,
            "outbound": decision.outbound.name(),
            "protocol": decision.outbound.protocol(),
            "exit_type": decision.outbound.exit_category(),
            "remote_endpoint": decision.outbound.remote_endpoint(&decision.target),
        }))
    })
}

/// Live + recent connection-level diagnostics (`connecting`, `active`, `closed`, `failed`)
/// exposing target domain, Fake-IP restoration, matched rule, outbound node, exit type, and redacted errors.
/// Merges the dedicated `failed_diagnostics` ring into the snapshot (deduplicated by `id`) so heavy
/// routine `active`/`closed` traffic churn never evicts real connection failures from Android's UI.
pub fn android_get_diagnostics_core(limit: usize) -> serde_json::Value {
    let capped = limit.clamp(1, 500);
    if let Some((_, engine)) = live_runtime_and_engine() {
        let mut entries = engine.hub().diagnostics_snapshot(capped);
        let failed = engine.hub().failed_diagnostics_snapshot(capped.min(100));
        if !failed.is_empty() {
            let mut seen: std::collections::HashSet<String> =
                entries.iter().map(|e| e.id.clone()).collect();
            for item in failed {
                if seen.insert(item.id.clone()) {
                    entries.push(item);
                }
            }
            entries.sort_by_key(|a| std::cmp::Reverse(a.start_epoch_ms));
        }
        serde_json::json!({
            "ok": true,
            "vpnRunning": true,
            "diagnostics": entries,
        })
    } else {
        serde_json::json!({
            "ok": true,
            "vpnRunning": false,
            "diagnostics": [],
        })
    }
}

pub fn android_clear_diagnostics_core() -> bool {
    if let Some((_, engine)) = live_runtime_and_engine() {
        engine.hub().clear_diagnostics();
        true
    } else {
        false
    }
}

/// Offline + Live routing preset snapshot (`smart-cn`, `global`, `direct`, `custom`).
pub fn android_get_routing_snapshot_core(state_dir: &Path) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    if let Some((_, engine)) = live_runtime_and_engine() {
        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let snap = mgr
            .routing_snapshot()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        return Ok(serde_json::json!({
            "ok": true,
            "vpnRunning": true,
            "routing": snap,
        }));
    }
    let mgr = ProfileManager::open_or_init(state_dir)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let snap = mgr
        .routing_snapshot()
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    Ok(serde_json::json!({
        "ok": true,
        "vpnRunning": false,
        "routing": snap,
    }))
}

/// Switch between the 4 routing presets (`smart-cn`, `global`, `direct`, `custom`) offline or live,
/// automatically backing up & restoring user custom rules without destructive overwrite.
pub fn android_set_routing_preset_core(
    state_dir: &Path,
    preset_str: &str,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    let choice = RoutingPresetChoice::parse_str(preset_str)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;

    if let Some((runtime, engine)) = live_runtime_and_engine() {
        if engine.demo_info().enabled {
            match choice {
                RoutingPresetChoice::Global => engine.set_mode(RunMode::Global),
                RoutingPresetChoice::Direct => engine.set_mode(RunMode::Direct),
                RoutingPresetChoice::SmartCn | RoutingPresetChoice::Custom => {
                    engine.set_mode(RunMode::Rule)
                }
            }
            return android_node_manager_snapshot_core(state_dir);
        }
        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let eng_state_dir = engine_state_dir_opt(&engine);

        // Phase 1 (Prepare — pure memory, ZERO disk/index writes): compute candidate config
        // matching `ProfileManager::apply_routing_preset`, sanitize for Android local-only,
        // and validate before touching disk.
        let (mut candidate_cfg, _) = mgr
            .load_active_config()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let snap_before = mgr.snapshot();
        let active_meta = snap_before
            .profiles
            .iter()
            .find(|p| p.id == snap_before.active_profile_id);
        let current_preset = active_meta
            .and_then(|p| p.rule_preset)
            .unwrap_or_else(|| classify_rule_preset(&candidate_cfg));
        let backup = active_meta
            .map(|p| p.custom_rules_backup.clone())
            .unwrap_or_default();
        let prev_sel = active_meta
            .map(|p| p.selected_groups.clone())
            .unwrap_or_default();

        match choice {
            RoutingPresetChoice::SmartCn => {
                if candidate_cfg.proxy_groups.is_empty() {
                    let mut proxies: Vec<String> = candidate_cfg
                        .proxies
                        .iter()
                        .map(|n| n.name().to_string())
                        .collect();
                    proxies.push("DIRECT".to_string());
                    candidate_cfg.proxy_groups.push(ProxyGroupConfig {
                        name: "PROXY".to_string(),
                        group_type: ProxyGroupType::Select,
                        proxies,
                        url: "http://www.gstatic.com/generate_204".to_string(),
                        interval: 300,
                        tolerance: 50,
                        strategy: None,
                    });
                }
                let primary = primary_proxy_group_for_config(&candidate_cfg);
                candidate_cfg.mode = RunMode::Rule;
                candidate_cfg.rules = ClashConfig::smart_cn_rules_for_group(&primary);
                if candidate_cfg.dns.direct_nameserver.is_empty() {
                    candidate_cfg.dns.direct_nameserver = default_smart_cn_direct_nameservers();
                }
            }
            RoutingPresetChoice::Global => {
                candidate_cfg.mode = RunMode::Global;
            }
            RoutingPresetChoice::Direct => {
                candidate_cfg.mode = RunMode::Direct;
            }
            RoutingPresetChoice::Custom => {
                candidate_cfg.mode = RunMode::Rule;
                if current_preset == RulePreset::SmartCn && !backup.is_empty() {
                    candidate_cfg.rules = backup;
                }
            }
        }
        enforce_android_local_only_config(&mut candidate_cfg);
        validate_profile_config_with_context(&candidate_cfg, &[], eng_state_dir.as_deref(), None)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let candidate_sel = default_selected_groups_for_config(&candidate_cfg, &prev_sel);

        // Phase 2: Activate live engine BEFORE writing disk or index.
        let prev_live_snap = engine.config_snapshot();
        let prev_live_sel = engine.router().manual_selections_snapshot();
        runtime
            .block_on(
                engine.activate_profile_config_with_selections(candidate_cfg, Some(&candidate_sel)),
            )
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;

        // Phase 3: Commit disk + index (rolling back live engine on disk error).
        let (_, mut committed_cfg) = match mgr.apply_routing_preset(choice) {
            Ok(res) => res,
            Err(err) => {
                let _ =
                    runtime.block_on(engine.activate_profile_config_with_selections(
                        prev_live_snap,
                        Some(&prev_live_sel),
                    ));
                return Err(redact_sensitive_text(&err.to_string()));
            }
        };
        if needs_local_only_sanitization(&committed_cfg) {
            enforce_android_local_only_config(&mut committed_cfg);
            let _ = mgr.persist_active_yaml(&committed_cfg, None, None);
        }
        return android_node_manager_snapshot_core(state_dir);
    }

    {
        let _offline_guard = OFFLINE_PROFILE_LOCK.lock();
        let mgr = ProfileManager::open_or_init(state_dir)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let (_, mut cfg) = mgr
            .apply_routing_preset(choice)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        if needs_local_only_sanitization(&cfg) {
            enforce_android_local_only_config(&mut cfg);
            let _ = mgr.persist_active_yaml(&cfg, None, None);
        }
        clear_offline_router_cache();
    }
    android_node_manager_snapshot_core(state_dir)
}

fn parse_custom_rules_input(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[')
        && let Ok(list) = serde_json::from_str::<Vec<String>>(trimmed)
    {
        return list;
    }
    raw.lines()
        .map(|l| l.trim().trim_start_matches("- ").trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// Save validated user custom rules (`RulePreset::Custom`) offline or live.
pub fn android_save_custom_rules_core(
    state_dir: &Path,
    rules_payload: &str,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    let rules = parse_custom_rules_input(rules_payload);
    if let Some((runtime, engine)) = live_runtime_and_engine() {
        let cleaned: Vec<String> = rules
            .into_iter()
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect();
        if cleaned.is_empty() {
            return Err(
                "custom rules list cannot be empty (include at least a final MATCH rule)"
                    .to_string(),
            );
        }

        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let eng_state_dir = engine_state_dir_opt(&engine);

        // Phase 1 (Prepare — pure memory, ZERO disk/index writes).
        let (mut candidate_cfg, _) = mgr
            .load_active_config()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        candidate_cfg.mode = RunMode::Rule;
        candidate_cfg.rules = cleaned.clone();
        enforce_android_local_only_config(&mut candidate_cfg);
        validate_profile_config_with_context(&candidate_cfg, &[], eng_state_dir.as_deref(), None)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let candidate_sel =
            default_selected_groups_for_config(&candidate_cfg, &mgr.active_selected_groups());

        // Phase 2: Activate live engine BEFORE writing disk or index.
        let prev_live_snap = engine.config_snapshot();
        let prev_live_sel = engine.router().manual_selections_snapshot();
        runtime
            .block_on(
                engine.activate_profile_config_with_selections(candidate_cfg, Some(&candidate_sel)),
            )
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;

        // Phase 3: Commit disk + index (rolling back live engine on disk error).
        let (_, mut committed_cfg) = match mgr.save_custom_rules(cleaned) {
            Ok(res) => res,
            Err(err) => {
                let _ =
                    runtime.block_on(engine.activate_profile_config_with_selections(
                        prev_live_snap,
                        Some(&prev_live_sel),
                    ));
                return Err(redact_sensitive_text(&err.to_string()));
            }
        };
        if needs_local_only_sanitization(&committed_cfg) {
            enforce_android_local_only_config(&mut committed_cfg);
            let _ = mgr.persist_active_yaml(&committed_cfg, None, None);
        }
        return android_node_manager_snapshot_core(state_dir);
    }

    {
        let _offline_guard = OFFLINE_PROFILE_LOCK.lock();
        let mgr = ProfileManager::open_or_init(state_dir)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let (_, mut cfg) = mgr
            .save_custom_rules(rules)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        if needs_local_only_sanitization(&cfg) {
            enforce_android_local_only_config(&mut cfg);
            let _ = mgr.persist_active_yaml(&cfg, None, None);
        }
        clear_offline_router_cache();
    }
    android_node_manager_snapshot_core(state_dir)
}

/// Query GeoSite / GeoIP database status (persisted cache vs built-in baseline, entry counts, expiration).
pub fn android_geodata_status_core(state_dir: &Path) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    if let Some((_, engine)) = live_runtime_and_engine() {
        let st = engine.geodata_status();
        return Ok(serde_json::json!({
            "ok": true,
            "geodata": st,
        }));
    }
    let gm = GeoDataManager::new(state_dir, Vec::new());
    Ok(serde_json::json!({
        "ok": true,
        "geodata": gm.status(),
    }))
}

/// Trigger an immediate GeoSite / GeoIP rule database update across mirrors (preserving existing data on failure).
pub fn android_update_geodata_core(state_dir: &Path) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    if let Some((runtime, engine)) = live_runtime_and_engine() {
        let st = runtime
            .block_on(engine.update_geodata())
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        return Ok(serde_json::json!({
            "ok": true,
            "geodata": st,
        }));
    }

    let gm = GeoDataManager::new(state_dir, Vec::new());
    let temp_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Tokio init failed: {e}"))?;
    let st = temp_rt
        .block_on(gm.update_default_mirrors())
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    clear_offline_router_cache();
    Ok(serde_json::json!({
        "ok": true,
        "geodata": st,
    }))
}

/// Offline + Live rule-matching explainer (`www.baidu.com`, `www.google.com`, `114.114.114.114`, etc.).
pub fn android_explain_rule_with_state_dir_core(
    state_dir: &Path,
    target_raw: &str,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    let target = parse_explain_target(target_raw)?;
    if let Some((runtime, engine)) = live_runtime_and_engine() {
        let router = engine.router();
        let decision = runtime.block_on(router.route_async(None, &target));
        return Ok(serde_json::json!({
            "ok": true,
            "vpnRunning": true,
            "input": target_raw,
            "normalized_target": decision.target.to_string(),
            "restored_from_fake_ip": decision.restored_from_fake_ip.map(|ip| ip.to_string()),
            "mode": router.mode(),
            "rule_type": decision.rule_type,
            "rule_payload": decision.rule_payload,
            "chains": decision.chains,
            "outbound": decision.outbound.name(),
            "protocol": decision.outbound.protocol(),
            "exit_type": decision.outbound.exit_category(),
            "remote_endpoint": decision.outbound.remote_endpoint(&decision.target),
        }));
    }

    let mgr = ProfileManager::open_or_init(state_dir)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let (cfg, _) = mgr
        .load_active_config()
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let saved_sel = mgr.active_selected_groups();
    let (router, _, runtime) = get_or_build_offline_router(&cfg, &saved_sel, Some(state_dir))?;
    let decision = runtime.block_on(router.route_async(None, &target));
    Ok(serde_json::json!({
        "ok": true,
        "vpnRunning": false,
        "input": target_raw,
        "normalized_target": decision.target.to_string(),
        "restored_from_fake_ip": decision.restored_from_fake_ip.map(|ip| ip.to_string()),
        "mode": router.mode(),
        "rule_type": decision.rule_type,
        "rule_payload": decision.rule_payload,
        "chains": decision.chains,
        "outbound": decision.outbound.name(),
        "protocol": decision.outbound.protocol(),
        "exit_type": decision.outbound.exit_category(),
        "remote_endpoint": decision.outbound.remote_endpoint(&decision.target),
    }))
}

async fn run_router_latency_probe(
    router: Arc<Router>,
    node_names: Vec<String>,
    target_name: Option<String>,
    probe_url: String,
    timeout: Duration,
) -> usize {
    if let Some(single) = target_name {
        let _ = router.test_delay(&single, &probe_url, timeout).await;
        1
    } else {
        let count = node_names.len();
        let sem = Arc::new(tokio::sync::Semaphore::new(16));
        let mut set = tokio::task::JoinSet::new();
        for name in node_names {
            let r = Arc::clone(&router);
            let u = probe_url.clone();
            let sem_clone = Arc::clone(&sem);
            set.spawn(async move {
                let _permit = sem_clone.acquire().await.ok();
                let _ = r.test_delay(&name, &u, timeout).await;
            });
        }
        while set.join_next().await.is_some() {}
        router.refresh_auto_groups(timeout).await;
        count
    }
}

/// Offline + Live latency probe for a single node/group or all saved concrete nodes.
pub fn android_test_latency_core(
    state_dir: &Path,
    target_name: Option<&str>,
    probe_url: Option<&str>,
    timeout_ms: u64,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    let clean_target = target_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let timeout = Duration::from_millis(timeout_ms.clamp(300, 12_000));

    if let Some((runtime, engine)) = live_runtime_and_engine() {
        let default_url = {
            let d = engine.demo_info();
            if d.enabled && !d.http_benchmark_origin.is_empty() {
                format!("{}/generate_204", d.http_benchmark_origin)
            } else {
                "http://www.gstatic.com/generate_204".to_string()
            }
        };
        let url = probe_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or(default_url);
        let cfg = engine.config_snapshot();
        let node_names: Vec<String> = cfg.proxies.iter().map(|p| p.name().to_string()).collect();
        let router = engine.router();
        let tested = runtime.block_on(run_router_latency_probe(
            Arc::clone(&router),
            node_names,
            clean_target,
            url,
            timeout,
        ));
        sync_delays_from_router(&router);
        let delays = collect_delays_map_from_router(&router);
        return Ok(serde_json::json!({
            "ok": true,
            "tested": tested,
            "delays": delays,
        }));
    }

    let mgr = ProfileManager::open_or_init(state_dir)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let (cfg, _) = mgr
        .load_active_config()
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let saved_sel = mgr.active_selected_groups();
    let (router, _, runtime) = get_or_build_offline_router(&cfg, &saved_sel, Some(state_dir))?;
    let node_names: Vec<String> = cfg.proxies.iter().map(|p| p.name().to_string()).collect();
    let url = probe_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("http://www.gstatic.com/generate_204")
        .to_string();

    let tested = runtime.block_on(run_router_latency_probe(
        Arc::clone(&router),
        node_names,
        clean_target,
        url,
        timeout,
    ));
    sync_delays_from_router(&router);
    let delays = collect_delays_map_from_router(&router);
    Ok(serde_json::json!({
        "ok": true,
        "tested": tested,
        "delays": delays,
    }))
}

/// Offline + Live snapshot of all saved profiles in `ProfileManager`.
pub fn android_profiles_snapshot_core(state_dir: &Path) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    if let Some((_, engine)) = live_runtime_and_engine() {
        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let snap = mgr.snapshot();
        let demo_active = engine.demo_info().enabled;
        return Ok(serde_json::json!({
            "ok": true,
            "vpnRunning": true,
            "demoActive": demo_active,
            "demo_mode": demo_active,
            "profilesSnapshot": serialize_profiles_snapshot_json(&snap),
        }));
    }
    let mgr = ProfileManager::open_or_init(state_dir)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let snap = mgr.snapshot();
    Ok(serde_json::json!({
        "ok": true,
        "vpnRunning": false,
        "demoActive": false,
        "demo_mode": false,
        "profilesSnapshot": serialize_profiles_snapshot_json(&snap),
    }))
}

/// Switch active profile offline or live (2-phase atomic: Prepare -> Sanitize -> Activate -> Commit,
/// preserving Android virtual TUN fd bridge with zero disk/index desync on failure).
pub fn android_activate_profile_core(
    state_dir: &Path,
    profile_id: &str,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    if let Some((runtime, engine)) = live_runtime_and_engine() {
        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let eng_state_dir = engine_state_dir_opt(&engine);

        // Phase 1 (Prepare — read with .yaml.bak recovery + validate, ZERO index mutation).
        let mut prepared = mgr
            .prepare_activate_profile(profile_id, eng_state_dir.as_deref(), None)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let needs_sanitize = needs_local_only_sanitization(&prepared.config);
        enforce_android_local_only_config(&mut prepared.config);

        // Phase 2: Activate live engine BEFORE committing active_profile_id to disk.
        let prev_live_snap = engine.config_snapshot();
        let prev_live_sel = engine.router().manual_selections_snapshot();
        let sanitized_cfg = prepared.config.clone();
        let selected_groups = prepared.selected_groups.clone();
        runtime
            .block_on(engine.activate_profile_config_with_selections(
                sanitized_cfg.clone(),
                Some(&selected_groups),
            ))
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;

        // Phase 3: Commit disk + index (rolling back live engine on disk error).
        let activated_name = redact_sensitive_text(&prepared.profile_name);
        let activated_proxies = prepared.proxy_count;
        let activated_rules = prepared.rule_count;
        let activated_fake_ip = sanitized_cfg.dns.fake_ip_range.clone();
        let commit_res = (|| -> Result<(), String> {
            if needs_sanitize {
                mgr.persist_profile_yaml(profile_id, &sanitized_cfg, None, Some(&selected_groups))
                    .map_err(|e| redact_sensitive_text(&e.to_string()))?;
            }
            mgr.commit_prepared_activation(prepared)
                .map_err(|e| redact_sensitive_text(&e.to_string()))?;
            Ok(())
        })();
        if let Err(err) = commit_res {
            let _ = runtime.block_on(
                engine
                    .activate_profile_config_with_selections(prev_live_snap, Some(&prev_live_sel)),
            );
            return Err(err);
        }
        engine.hub().push_log(
            "info",
            format!(
                "Activated profile '{activated_name}' ({activated_proxies} nodes, {activated_rules} rules, fake-ip={activated_fake_ip})"
            ),
        );
        return android_profiles_snapshot_core(state_dir);
    }
    {
        let _offline_guard = OFFLINE_PROFILE_LOCK.lock();
        let mgr = ProfileManager::open_or_init(state_dir)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let mut prepared = mgr
            .prepare_activate_profile(profile_id, Some(state_dir), None)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let needs_sanitize = needs_local_only_sanitization(&prepared.config);
        enforce_android_local_only_config(&mut prepared.config);
        if needs_sanitize {
            mgr.persist_profile_yaml(
                profile_id,
                &prepared.config,
                None,
                Some(&prepared.selected_groups),
            )
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        }
        mgr.commit_prepared_activation(prepared)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        clear_offline_router_cache();
    }
    android_profiles_snapshot_core(state_dir)
}

/// Delete a non-active profile offline or live.
pub fn android_delete_profile_core(
    state_dir: &Path,
    profile_id: &str,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    if let Some((_, engine)) = live_runtime_and_engine() {
        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        mgr.delete_profile(profile_id)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        return android_profiles_snapshot_core(state_dir);
    }
    {
        let _offline_guard = OFFLINE_PROFILE_LOCK.lock();
        let mgr = ProfileManager::open_or_init(state_dir)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        mgr.delete_profile(profile_id)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    }
    android_profiles_snapshot_core(state_dir)
}

/// Refresh an HTTPS subscription profile offline or live (preserving existing YAML on failure).
pub fn android_refresh_profile_core(
    state_dir: &Path,
    profile_id: &str,
) -> Result<serde_json::Value, String> {
    android_refresh_profile_with_strict_core(state_dir, profile_id, false)
}

/// 2-phase transactional HTTPS subscription refresh with opt-in `strict_compat` enforcement,
/// pre-commit Android local-only sanitization (single atomic disk write), and full
/// `compatibilityReport` output.
pub fn android_refresh_profile_with_strict_core(
    state_dir: &Path,
    profile_id: &str,
    strict_compat: bool,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    if let Some((runtime, engine)) = live_runtime_and_engine() {
        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let eng_state_dir = engine_state_dir_opt(&engine);

        // Phase 1 (Prepare — pure memory, ZERO disk/index writes).
        let mut prepared = match runtime.block_on(mgr.prepare_refresh_subscription(
            profile_id,
            strict_compat,
            eng_state_dir.as_deref(),
            None,
        )) {
            Ok(p) => p,
            Err(err) => {
                mgr.record_profile_error(profile_id, &err.to_string());
                return Err(redact_sensitive_text(&err.to_string()));
            }
        };

        // Android local-only sanitization in memory BEFORE activating & committing.
        if let Err(err) = sanitize_android_prepared_yaml(&mut prepared.config, &mut prepared.yaml) {
            mgr.record_profile_error(profile_id, &err);
            return Err(err);
        }

        let is_active = mgr.active_profile_id() == profile_id;
        let prev_live_snap = engine.config_snapshot();
        let prev_live_sel = engine.router().manual_selections_snapshot();

        // Phase 2: Activate live engine BEFORE committing disk + index.
        if is_active
            && !engine.demo_info().enabled
            && let Err(err) = runtime.block_on(engine.activate_profile_config_with_selections(
                prepared.config.clone(),
                Some(&prepared.selected_groups),
            ))
        {
            mgr.record_profile_error(profile_id, &err.to_string());
            return Err(redact_sensitive_text(&err.to_string()));
        }

        let cfg = prepared.config.clone();
        let compat = prepared.compatibility_report.clone();
        let rule_sanitization = prepared.rule_sanitization.clone();
        let prev_cfg = prepared.prev_config.clone();

        // Phase 3: Single atomic disk + index commit (rolling back live engine on disk error).
        let meta = match mgr.commit_prepared_refresh(prepared) {
            Ok(m) => m,
            Err(err) => {
                if is_active && !engine.demo_info().enabled {
                    let _ = runtime.block_on(engine.activate_profile_config_with_selections(
                        prev_live_snap,
                        Some(&prev_live_sel),
                    ));
                }
                mgr.record_profile_error(profile_id, &err.to_string());
                return Err(redact_sensitive_text(&err.to_string()));
            }
        };

        let diff_opt = prev_cfg
            .as_ref()
            .map(|prev| proxy_core::audit::diff_configs(prev, &cfg));
        let audit = proxy_core::audit::audit_config(&cfg);
        let cfg_mode = cfg.mode;

        engine.hub().push_log(
            "info",
            format!(
                "Refreshed subscription '{}' ({} nodes, security grade {} {}/100)",
                meta.name, meta.proxy_count, audit.grade, audit.score
            ),
        );
        if let Some(warn_msg) = compat.warning_summary(cfg_mode) {
            engine
                .hub()
                .push_log("warn", format!("[Profile '{}'] {warn_msg}", meta.name));
        }

        let rule_sanitization_json = rule_sanitization
            .as_ref()
            .map(|r| build_rule_sanitization_json(r, cfg_mode));
        let compatibility_report_json = build_compatibility_report_json(&compat, cfg_mode);
        let mut base = android_profiles_snapshot_core(state_dir)?;
        if let Some(obj) = base.as_object_mut() {
            obj.insert(
                "refreshedProfile".to_string(),
                serialize_profile_metadata_json(&meta),
            );
            obj.insert("diff".to_string(), serde_json::json!(diff_opt));
            obj.insert("auditScore".to_string(), serde_json::json!(audit.score));
            obj.insert("auditGrade".to_string(), serde_json::json!(audit.grade));
            obj.insert(
                "skippedUnsupported".to_string(),
                serde_json::json!(compat.skipped_proxies),
            );
            obj.insert(
                "ruleSanitization".to_string(),
                serde_json::json!(rule_sanitization_json),
            );
            obj.insert("compatibilityReport".to_string(), compatibility_report_json);
        }
        return Ok(base);
    }

    let (meta, diff_opt, score, grade, compat, rule_sanitization, cfg_mode) = {
        let _offline_guard = OFFLINE_PROFILE_LOCK.lock();
        let mgr = ProfileManager::open_or_init(state_dir)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let temp_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("Tokio init failed: {e}"))?;
        let mut prepared = match temp_rt.block_on(mgr.prepare_refresh_subscription(
            profile_id,
            strict_compat,
            Some(state_dir),
            None,
        )) {
            Ok(p) => p,
            Err(err) => {
                mgr.record_profile_error(profile_id, &err.to_string());
                return Err(redact_sensitive_text(&err.to_string()));
            }
        };
        if let Err(err) = sanitize_android_prepared_yaml(&mut prepared.config, &mut prepared.yaml) {
            mgr.record_profile_error(profile_id, &err);
            return Err(err);
        }
        let cfg = prepared.config.clone();
        let compat = prepared.compatibility_report.clone();
        let rule_sanitization = prepared.rule_sanitization.clone();
        let prev_cfg = prepared.prev_config.clone();
        let meta = match mgr.commit_prepared_refresh(prepared) {
            Ok(m) => m,
            Err(err) => {
                mgr.record_profile_error(profile_id, &err.to_string());
                return Err(redact_sensitive_text(&err.to_string()));
            }
        };
        clear_offline_router_cache();
        let diff_opt = prev_cfg
            .as_ref()
            .map(|prev| proxy_core::audit::diff_configs(prev, &cfg));
        let audit = proxy_core::audit::audit_config(&cfg);
        (
            meta,
            diff_opt,
            audit.score,
            audit.grade,
            compat,
            rule_sanitization,
            cfg.mode,
        )
    };
    let rule_sanitization_json = rule_sanitization
        .as_ref()
        .map(|r| build_rule_sanitization_json(r, cfg_mode));
    let compatibility_report_json = build_compatibility_report_json(&compat, cfg_mode);
    let mut base = android_profiles_snapshot_core(state_dir)?;
    if let Some(obj) = base.as_object_mut() {
        obj.insert(
            "refreshedProfile".to_string(),
            serialize_profile_metadata_json(&meta),
        );
        obj.insert("diff".to_string(), serde_json::json!(diff_opt));
        obj.insert("auditScore".to_string(), serde_json::json!(score));
        obj.insert("auditGrade".to_string(), serde_json::json!(grade));
        obj.insert(
            "skippedUnsupported".to_string(),
            serde_json::json!(compat.skipped_proxies),
        );
        obj.insert(
            "ruleSanitization".to_string(),
            serde_json::json!(rule_sanitization_json),
        );
        obj.insert("compatibilityReport".to_string(), compatibility_report_json);
    }
    Ok(base)
}

/// Retrieve the active profile's redacted YAML + rules list offline or live.
pub fn android_get_active_yaml_core(state_dir: &Path) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    if let Some((_, engine)) = live_runtime_and_engine() {
        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let (cfg, _) = mgr
            .load_active_config()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let redacted_yaml = cfg
            .redacted()
            .to_yaml_string()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let routing = mgr.routing_snapshot().ok();
        return Ok(serde_json::json!({
            "ok": true,
            "activeProfileId": mgr.active_profile_id(),
            "yaml": redacted_yaml,
            "rules": cfg.rules,
            "routing": routing,
        }));
    }

    let mgr = ProfileManager::open_or_init(state_dir)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let (cfg, _) = mgr
        .load_active_config()
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let redacted_yaml = cfg
        .redacted()
        .to_yaml_string()
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let routing = mgr.routing_snapshot().ok();
    Ok(serde_json::json!({
        "ok": true,
        "activeProfileId": mgr.active_profile_id(),
        "yaml": redacted_yaml,
        "rules": cfg.rules,
        "routing": routing,
    }))
}

/// Save edited YAML into the active profile offline or live (2-phase atomic: Prepare -> Sanitize ->
/// Activate live -> Commit disk+index; safely restoring `***REDACTED***` node credentials with zero
/// disk write if validation or live activation fails).
pub fn android_save_active_yaml_core(
    state_dir: &Path,
    yaml_text: &str,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    if let Some((runtime, engine)) = live_runtime_and_engine() {
        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let active_id = mgr.active_profile_id();
        let eng_state_dir = engine_state_dir_opt(&engine);
        let prev_live_snap = engine.config_snapshot();
        let prev_live_sel = engine.router().manual_selections_snapshot();

        // Phase 1 (Prepare — pure memory, ZERO disk/index writes).
        let prepared = prepare_android_yaml_update(
            &mgr,
            &active_id,
            yaml_text,
            Some(&prev_live_snap),
            eng_state_dir.as_deref(),
        )?;

        // Phase 2: Activate live engine BEFORE writing disk or index.
        runtime
            .block_on(engine.activate_profile_config_with_selections(
                prepared.config.clone(),
                Some(&prepared.selected_groups),
            ))
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;

        // Phase 3: Commit disk + index (rolling back live engine on disk error).
        let live_sel = engine.router().manual_selections_snapshot();
        if let Err(err) = mgr.commit_prepared_yaml_update(prepared, Some(&live_sel)) {
            let _ = runtime.block_on(
                engine
                    .activate_profile_config_with_selections(prev_live_snap, Some(&prev_live_sel)),
            );
            return Err(redact_sensitive_text(&err.to_string()));
        }
        return android_node_manager_snapshot_core(state_dir);
    }

    {
        let _offline_guard = OFFLINE_PROFILE_LOCK.lock();
        let mgr = ProfileManager::open_or_init(state_dir)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let active_id = mgr.active_profile_id();
        let prepared =
            prepare_android_yaml_update(&mgr, &active_id, yaml_text, None, Some(state_dir))?;
        let _ = mgr
            .commit_prepared_yaml_update(prepared, None)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        clear_offline_router_cache();
    }
    android_node_manager_snapshot_core(state_dir)
}

/// Toggle the built-in self-contained Multi-Protocol Demo Sandbox while VPN is running.
pub fn android_set_demo_sandbox_core(enable: bool) -> Result<serde_json::Value, String> {
    let (runtime, engine) =
        live_runtime_and_engine().ok_or_else(|| "VPN engine is not running".to_string())?;
    runtime
        .block_on(engine.set_demo_sandbox(enable))
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    Ok(serde_json::json!({
        "ok": true,
        "demoActive": engine.demo_info().enabled,
    }))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeGetDiagnosticsJson(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
    limit: jint,
) -> jstring {
    jni_json_guarded(env, |_| {
        let lim = if limit <= 0 { 150usize } else { limit as usize };
        Ok(android_get_diagnostics_core(lim))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeClearDiagnostics(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jboolean {
    jni_bool_guarded(android_clear_diagnostics_core)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeGetRoutingSnapshotJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        android_get_routing_snapshot_core(Path::new(dir.trim()))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeSetRoutingPresetJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    preset_jstr: JString<'local>,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let preset = jstring_to_rust(env, &preset_jstr)?;
        android_set_routing_preset_core(Path::new(dir.trim()), &preset)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeSaveCustomRulesJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    rules_jstr: JString<'local>,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let rules = jstring_to_rust(env, &rules_jstr)?;
        android_save_custom_rules_core(Path::new(dir.trim()), &rules)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeGetGeoDataStatusJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        android_geodata_status_core(Path::new(dir.trim()))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeUpdateGeoDataJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        android_update_geodata_core(Path::new(dir.trim()))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeExplainRuleWithStateDirJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    target_jstr: JString<'local>,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let target = jstring_to_rust(env, &target_jstr)?;
        android_explain_rule_with_state_dir_core(Path::new(dir.trim()), &target)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeTestLatencyJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    target_name_jstr: JString<'local>,
    probe_url_jstr: JString<'local>,
    timeout_ms: jlong,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let target_name = jstring_to_rust(env, &target_name_jstr)?;
        let probe_url = jstring_to_rust(env, &probe_url_jstr)?;
        let t_ms = if timeout_ms <= 0 {
            4000u64
        } else {
            timeout_ms as u64
        };
        android_test_latency_core(
            Path::new(dir.trim()),
            Some(target_name.as_str()),
            Some(probe_url.as_str()),
            t_ms,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeGetProfilesSnapshotJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        android_profiles_snapshot_core(Path::new(dir.trim()))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeActivateProfileJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    profile_id_jstr: JString<'local>,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let id = jstring_to_rust(env, &profile_id_jstr)?;
        android_activate_profile_core(Path::new(dir.trim()), id.trim())
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeDeleteProfileJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    profile_id_jstr: JString<'local>,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let id = jstring_to_rust(env, &profile_id_jstr)?;
        android_delete_profile_core(Path::new(dir.trim()), id.trim())
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeRefreshProfileJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    profile_id_jstr: JString<'local>,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let id = jstring_to_rust(env, &profile_id_jstr)?;
        android_refresh_profile_core(Path::new(dir.trim()), id.trim())
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeRefreshProfileWithStrictJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    profile_id_jstr: JString<'local>,
    strict_compat: jboolean,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let id = jstring_to_rust(env, &profile_id_jstr)?;
        android_refresh_profile_with_strict_core(
            Path::new(dir.trim()),
            id.trim(),
            strict_compat == JNI_TRUE,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeGetActiveYamlJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        android_get_active_yaml_core(Path::new(dir.trim()))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeSaveActiveYamlJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    yaml_jstr: JString<'local>,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let yaml = jstring_to_rust(env, &yaml_jstr)?;
        android_save_active_yaml_core(Path::new(dir.trim()), &yaml)
    })
}

/// Toggle low-power / screen-off Doze battery saver mode on the live Android `ProxyEngine`.
pub fn android_set_low_power_mode_core(enabled: bool) -> bool {
    if let Some((runtime, engine)) = live_runtime_and_engine() {
        engine.set_low_power_mode(enabled);
        if !enabled {
            maybe_spawn_active_leaf_delay_probe(
                runtime.handle(),
                &engine,
                Some(STALE_ACTIVE_DELAY_MAX_AGE_MS),
            );
        }
        true
    } else {
        false
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeSetLowPowerMode(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    enable: jboolean,
) -> jboolean {
    jni_bool_guarded(|| android_set_low_power_mode_core(enable == JNI_TRUE))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeSetDemoSandboxJson(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
    enable: jboolean,
) -> jstring {
    jni_json_guarded(env, |_| {
        ensure_tracing_initialized();
        android_set_demo_sandbox_core(enable == JNI_TRUE)
    })
}

/// Update profile display name and/or subscription auto-update interval (`None` = unchanged,
/// `Some(None)` / `Some(Some(0))` = disabled, `Some(Some(secs))` = interval >= 60s) offline or live.
pub fn android_update_profile_settings_core(
    state_dir: &Path,
    profile_id: &str,
    name: Option<String>,
    auto_update_interval_secs: Option<Option<u64>>,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    let patch = proxy_core::profile::ProfileSettingsPatch {
        name,
        auto_update_interval_secs,
    };
    if let Some((_, engine)) = live_runtime_and_engine() {
        let mgr = engine
            .ensure_profile_manager()
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        let meta = mgr
            .update_profile_settings(profile_id, patch)
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        return Ok(serde_json::json!({
            "ok": true,
            "vpnRunning": true,
            "profile": serialize_profile_metadata_json(&meta),
            "profilesSnapshot": serialize_profiles_snapshot_json(&mgr.snapshot()),
        }));
    }

    let _offline_guard = OFFLINE_PROFILE_LOCK.lock();
    let mgr = ProfileManager::open_or_init(state_dir)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let meta = mgr
        .update_profile_settings(profile_id, patch)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    Ok(serde_json::json!({
        "ok": true,
        "vpnRunning": false,
        "profile": serialize_profile_metadata_json(&meta),
        "profilesSnapshot": serialize_profiles_snapshot_json(&mgr.snapshot()),
    }))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeUpdateProfileSettingsJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    profile_id_jstr: JString<'local>,
    name_jstr: JString<'local>,
    interval_secs: jlong,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let id = jstring_to_rust(env, &profile_id_jstr)?;
        let name_raw = jstring_to_rust(env, &name_jstr)?;
        let name_opt = {
            let t = name_raw.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        };
        let interval_opt = if interval_secs < 0 {
            None
        } else if interval_secs == 0 {
            Some(None)
        } else {
            Some(Some(interval_secs as u64))
        };
        android_update_profile_settings_core(
            Path::new(dir.trim()),
            id.trim(),
            name_opt,
            interval_opt,
        )
    })
}

/// Enable or disable Android debug diagnostic mode offline or live.
pub fn android_set_debug_logging_core(enabled: bool) -> bool {
    let prev = ANDROID_DEBUG_LOGGING.swap(enabled, Ordering::AcqRel);
    if let Some((_, engine)) = live_runtime_and_engine() {
        engine.hub().set_debug_mode(enabled);
        if prev != enabled {
            engine.hub().push_log(
                "info",
                if enabled {
                    "[DEBUG] Android diagnostic capture mode enabled"
                } else {
                    "[DEBUG] Android diagnostic capture mode disabled"
                },
            );
        }
    }
    true
}

pub fn android_is_debug_logging_core() -> bool {
    ANDROID_DEBUG_LOGGING.load(Ordering::Acquire)
}

fn percentile_u64(sorted: &[u64], pct: usize) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted.get(idx).copied()
}

fn build_redacted_active_profile_summary(
    mgr: &ProfileManager,
) -> (Option<String>, Option<serde_json::Value>) {
    let routing_preset = mgr
        .routing_snapshot()
        .ok()
        .map(|r| r.active_choice.as_str().to_string());
    let snap = mgr.snapshot();
    let active_profile = snap
        .profiles
        .into_iter()
        .find(|p| p.id == snap.active_profile_id)
        .map(|meta| {
            let subscription_host = if meta.subscription_url_redacted.is_some() {
                serde_json::Value::String("<redacted>".to_string())
            } else {
                serde_json::Value::Null
            };
            serde_json::json!({
                "name": redact_sensitive_text(&meta.name),
                "kind": meta.kind,
                "proxyCount": meta.proxy_count,
                "manualProxyCount": meta.manual_proxy_count,
                "groupCount": meta.group_count,
                "ruleCount": meta.rule_count,
                "lastSkippedCount": meta.last_skipped_count,
                "lastFilteredRuleCount": meta.last_filtered_rule_count,
                "lastEmptiedGroupCount": meta.last_emptied_group_count,
                "lastPrunedProviderCount": meta.last_pruned_provider_count,
                "lastRewrittenRuleCount": meta.last_rewritten_rule_count,
                "lastDowngradedGroupCount": meta.last_downgraded_group_count,
                "matchOnlyFallbackTarget": meta.match_only_fallback_target,
                "autoUpdateIntervalSecs": meta.auto_update_interval_secs,
                "lastUpdatedMs": meta.last_updated_ms,
                "subscriptionHost": subscription_host,
                "lastError": meta.last_error.as_deref().map(redact_sensitive_text),
            })
        });
    (routing_preset, active_profile)
}

struct WindowDiagnosticSections {
    carry_over_count: usize,
    carry_over_active_count: usize,
    window_connections: usize,
    window_tcp: usize,
    window_udp: usize,
    window_failed: usize,
    window_cancelled: usize,
    window_zero_rx: usize,
    window_fake_ip_restored: usize,
    outbound_stats_json: Vec<serde_json::Value>,
    top_domains_json: Vec<serde_json::Value>,
    carry_over_connections_json: Vec<serde_json::Value>,
    failed_connections_json: Vec<serde_json::Value>,
    slow_connections_json: Vec<serde_json::Value>,
    recent_connections_json: Vec<serde_json::Value>,
}

fn build_window_diagnostic_sections(
    conns: &[proxy_core::tracker::ConnectionSnapshot],
    since_epoch_ms: u64,
    until_epoch_ms: u64,
    delays_map: &HashMap<String, u64>,
) -> WindowDiagnosticSections {
    let mut carry_over_count = 0usize;
    let mut carry_over_active_count = 0usize;
    let mut carry_over_conns = Vec::new();
    let mut window_conns = Vec::with_capacity(conns.len());
    for c in conns {
        if c.start_epoch_ms < since_epoch_ms {
            if c.status == "active" || c.end_epoch_ms.is_none_or(|end| end >= since_epoch_ms) {
                carry_over_count += 1;
                if c.status == "active" {
                    carry_over_active_count += 1;
                }
                carry_over_conns.push(c);
            }
        } else if c.start_epoch_ms <= until_epoch_ms {
            window_conns.push(c);
        }
    }

    carry_over_conns.sort_by(|a, b| {
        let a_total = a.upload.saturating_add(a.download);
        let b_total = b.upload.saturating_add(b.download);
        b_total
            .cmp(&a_total)
            .then_with(|| a.start_epoch_ms.cmp(&b.start_epoch_ms))
            .then_with(|| a.id.cmp(&b.id))
    });
    let age_ref_ms = if until_epoch_ms == u64::MAX {
        proxy_core::tracker::TelemetryHub::now_ms()
    } else {
        until_epoch_ms
    };
    let carry_over_connections_json: Vec<serde_json::Value> = carry_over_conns
        .into_iter()
        .take(10)
        .map(|c| {
            let safe_host = redact_sensitive_text(&c.metadata.host);
            let safe_rule = if c.rule_payload.is_empty() {
                redact_sensitive_text(&c.rule)
            } else {
                format!(
                    "{},{}",
                    redact_sensitive_text(&c.rule),
                    redact_sensitive_text(&c.rule_payload)
                )
            };
            // Active carry-over streams report live age at the end of the slice, whereas
            // closed/failed carry-over streams report their actual connection lifetime
            // (clamped to `age_ref_ms`) instead of inflating to the full slice window span.
            let duration_end_ms = if c.status == "active" {
                age_ref_ms
            } else {
                c.end_epoch_ms.unwrap_or(age_ref_ms).min(age_ref_ms)
            };
            serde_json::json!({
                "host": safe_host,
                "port": c.metadata.destination_port,
                "network": c.metadata.network,
                "status": c.status,
                "rule": safe_rule,
                "effectiveOutbound": redact_sensitive_text(&c.effective_outbound),
                "uploadBytes": c.upload,
                "downloadBytes": c.download,
                "ageMs": duration_end_ms.saturating_sub(c.start_epoch_ms),
            })
        })
        .collect();

    let mut window_connections_total = 0usize;
    let mut window_tcp = 0usize;
    let mut window_udp = 0usize;
    let mut window_failed = 0usize;
    let mut window_cancelled = 0usize;
    let mut window_zero_rx = 0usize;
    let mut window_fake_ip_restored = 0usize;

    #[derive(Default)]
    struct OutboundAgg {
        protocol: String,
        exit_type: String,
        connections: usize,
        failures: usize,
        cancelled: usize,
        zero_rx_count: usize,
        probe_connections: usize,
        probe_failures: usize,
        tcp_connections: usize,
        tcp_zero_rx_count: usize,
        tcp_download_bytes: u64,
        upload_bytes: u64,
        download_bytes: u64,
        handshakes: Vec<u64>,
    }

    #[derive(Default)]
    struct DomainAgg {
        connections: usize,
        failures: usize,
        upload_bytes: u64,
        download_bytes: u64,
        primary_rule: String,
        primary_outbound: String,
    }

    let mut by_outbound: HashMap<String, OutboundAgg> = HashMap::new();
    let mut by_domain: HashMap<String, DomainAgg> = HashMap::new();

    for c in &window_conns {
        let weight = c.coalesced_count.max(1) as usize;
        window_connections_total = window_connections_total.saturating_add(weight);
        let is_tcp = c.metadata.network.eq_ignore_ascii_case("tcp");
        let is_tcp_probe = proxy_core::tracker::is_tcp_echo_reachability_probe(
            &c.metadata.network,
            c.metadata.destination_port,
        );
        if c.metadata.network.eq_ignore_ascii_case("udp") {
            window_udp = window_udp.saturating_add(weight);
        } else {
            window_tcp = window_tcp.saturating_add(weight);
        }
        let is_failed = c.status == "failed" || c.error.is_some();
        if is_failed {
            window_failed = window_failed.saturating_add(weight);
        }
        let is_cancelled = !is_failed && c.status == "closed" && c.connect_duration_ms.is_none();
        if is_cancelled {
            window_cancelled = window_cancelled.saturating_add(weight);
        }
        let is_zero_rx = c.status == "closed" && c.download == 0 && c.upload > 0;
        if is_zero_rx {
            window_zero_rx = window_zero_rx.saturating_add(weight);
        }
        if c.metadata.fake_ip.is_some() {
            window_fake_ip_restored = window_fake_ip_restored.saturating_add(weight);
        }

        let ob_entry = by_outbound.entry(c.effective_outbound.clone()).or_default();
        if ob_entry.protocol.is_empty() {
            ob_entry.protocol.clone_from(&c.effective_protocol);
            ob_entry.exit_type.clone_from(&c.exit_type);
        }
        ob_entry.connections = ob_entry.connections.saturating_add(weight);
        if is_failed {
            ob_entry.failures = ob_entry.failures.saturating_add(weight);
        }
        if is_cancelled {
            ob_entry.cancelled = ob_entry.cancelled.saturating_add(weight);
        }
        if is_zero_rx {
            ob_entry.zero_rx_count = ob_entry.zero_rx_count.saturating_add(weight);
        }
        if is_tcp_probe {
            ob_entry.probe_connections = ob_entry.probe_connections.saturating_add(weight);
            if is_failed {
                ob_entry.probe_failures = ob_entry.probe_failures.saturating_add(weight);
            }
        } else if is_tcp {
            ob_entry.tcp_connections = ob_entry.tcp_connections.saturating_add(weight);
            ob_entry.tcp_download_bytes = ob_entry.tcp_download_bytes.saturating_add(c.download);
            if is_zero_rx {
                ob_entry.tcp_zero_rx_count = ob_entry.tcp_zero_rx_count.saturating_add(weight);
            }
        }
        ob_entry.upload_bytes = ob_entry.upload_bytes.saturating_add(c.upload);
        ob_entry.download_bytes = ob_entry.download_bytes.saturating_add(c.download);
        if is_tcp && let Some(ms) = c.connect_duration_ms {
            ob_entry.handshakes.push(ms);
        }

        let safe_host = redact_sensitive_text(&c.metadata.host);
        let dom_entry = by_domain.entry(safe_host).or_default();
        dom_entry.connections = dom_entry.connections.saturating_add(weight);
        if is_failed {
            dom_entry.failures = dom_entry.failures.saturating_add(weight);
        }
        dom_entry.upload_bytes = dom_entry.upload_bytes.saturating_add(c.upload);
        dom_entry.download_bytes = dom_entry.download_bytes.saturating_add(c.download);
        if dom_entry.primary_rule.is_empty() {
            dom_entry.primary_rule = if c.rule_payload.is_empty() {
                redact_sensitive_text(&c.rule)
            } else {
                format!(
                    "{},{}",
                    redact_sensitive_text(&c.rule),
                    redact_sensitive_text(&c.rule_payload)
                )
            };
            dom_entry.primary_outbound.clone_from(&c.effective_outbound);
        }
    }

    let mut outbound_stats: Vec<(usize, serde_json::Value)> = by_outbound
        .into_iter()
        .map(|(outbound_name, mut agg)| {
            agg.handshakes.sort_unstable();
            let p50 = percentile_u64(&agg.handshakes, 50);
            let p95 = percentile_u64(&agg.handshakes, 95);
            let max_hs = agg.handshakes.last().copied();
            let probe_delay = delays_map.get(&outbound_name).copied().filter(|&d| d > 0);
            let safe_name = redact_sensitive_text(&outbound_name);
            (
                agg.connections,
                serde_json::json!({
                    "outbound": safe_name,
                    "protocol": agg.protocol,
                    "exitType": agg.exit_type,
                    "latestProbeDelayMs": probe_delay,
                    "connections": agg.connections,
                    "failures": agg.failures,
                    "cancelled": agg.cancelled,
                    "zeroRxCount": agg.zero_rx_count,
                    "probeConnections": agg.probe_connections,
                    "probeFailures": agg.probe_failures,
                    "tcpConnections": agg.tcp_connections,
                    "tcpZeroRxCount": agg.tcp_zero_rx_count,
                    "tcpDownloadBytes": agg.tcp_download_bytes,
                    "handshakeSamples": agg.handshakes.len(),
                    "handshakeP50Ms": p50,
                    "handshakeP95Ms": p95,
                    "handshakeMaxMs": max_hs,
                    "uploadBytes": agg.upload_bytes,
                    "downloadBytes": agg.download_bytes,
                }),
            )
        })
        .collect();
    outbound_stats.sort_by_key(|(cnt, _)| std::cmp::Reverse(*cnt));
    let outbound_stats_json: Vec<serde_json::Value> =
        outbound_stats.into_iter().map(|(_, v)| v).collect();

    struct DomainRanked {
        host: String,
        connections: usize,
        total_bytes: u64,
        json: serde_json::Value,
    }
    let mut ranked_domains: Vec<DomainRanked> = by_domain
        .into_iter()
        .map(|(host, agg)| {
            let total_bytes = agg.upload_bytes.saturating_add(agg.download_bytes);
            let json = serde_json::json!({
                "host": host,
                "connections": agg.connections,
                "failures": agg.failures,
                "uploadBytes": agg.upload_bytes,
                "downloadBytes": agg.download_bytes,
                "primaryRule": agg.primary_rule,
                "primaryOutbound": redact_sensitive_text(&agg.primary_outbound),
            });
            DomainRanked {
                host,
                connections: agg.connections,
                total_bytes,
                json,
            }
        })
        .collect();
    ranked_domains.sort_by(|a, b| {
        b.connections
            .cmp(&a.connections)
            .then_with(|| b.total_bytes.cmp(&a.total_bytes))
            .then_with(|| a.host.cmp(&b.host))
    });
    if ranked_domains.len() > 20 {
        let mut remainder = ranked_domains.split_off(20);
        remainder.retain(|d| d.total_bytes > 0);
        remainder.sort_by(|a, b| {
            b.total_bytes
                .cmp(&a.total_bytes)
                .then_with(|| b.connections.cmp(&a.connections))
                .then_with(|| a.host.cmp(&b.host))
        });
        ranked_domains.extend(remainder.into_iter().take(10));
    }
    let top_domains_json: Vec<serde_json::Value> =
        ranked_domains.into_iter().map(|d| d.json).collect();

    let failed_in_window: Vec<_> = conns
        .iter()
        .filter(|c| {
            (c.error.is_some() || c.status == "failed") && {
                let fail_ts = c.end_epoch_ms.unwrap_or(c.start_epoch_ms);
                fail_ts >= since_epoch_ms && fail_ts <= until_epoch_ms
            }
        })
        .collect();
    let failed_in_window_total: usize = failed_in_window
        .iter()
        .map(|c| c.coalesced_count.max(1) as usize)
        .sum();
    window_failed = window_failed.max(failed_in_window_total);

    let mut prioritized_failed = failed_in_window;
    // Keep non-port-7 failures ahead of repetitive Java `InetAddress.isReachable()` TCP `:7`
    // probes (preserving newest-first order within each partition) so `:7` bursts never crowd out
    // real connection failures from the 80-entry diagnostic slice.
    prioritized_failed.sort_by_key(|c| {
        c.metadata.destination_port == 7 && c.metadata.network.eq_ignore_ascii_case("tcp")
    });

    let failed_connections_json: Vec<serde_json::Value> = prioritized_failed
        .into_iter()
        .take(80)
        .map(|c| {
            serde_json::json!({
                "host": redact_sensitive_text(&c.metadata.host),
                "destinationPort": c.metadata.destination_port,
                "network": c.metadata.network,
                "fakeIp": c.metadata.fake_ip,
                "rule": c.rule,
                "rulePayload": redact_sensitive_text(&c.rule_payload),
                "chains": c.chains.iter().map(|ch| redact_sensitive_text(ch)).collect::<Vec<_>>(),
                "effectiveOutbound": redact_sensitive_text(&c.effective_outbound),
                "effectiveProtocol": c.effective_protocol,
                "exitType": c.exit_type,
                "error": c.error.as_deref().map(redact_sensitive_text),
                "coalescedCount": c.coalesced_count.max(1),
                "startEpochMs": c.start_epoch_ms,
                "endEpochMs": c.end_epoch_ms,
            })
        })
        .collect();

    let mut slow_candidates: Vec<_> = window_conns
        .iter()
        .copied()
        .filter(|c| {
            c.metadata.network.eq_ignore_ascii_case("tcp") && c.connect_duration_ms.is_some()
        })
        .collect();
    slow_candidates.sort_by_key(|c| std::cmp::Reverse(c.connect_duration_ms.unwrap_or(0)));
    let slow_connections_json: Vec<serde_json::Value> = slow_candidates
        .into_iter()
        .take(40)
        .map(|c| {
            serde_json::json!({
                "host": redact_sensitive_text(&c.metadata.host),
                "destinationPort": c.metadata.destination_port,
                "network": c.metadata.network,
                "rule": c.rule,
                "rulePayload": redact_sensitive_text(&c.rule_payload),
                "effectiveOutbound": redact_sensitive_text(&c.effective_outbound),
                "effectiveProtocol": c.effective_protocol,
                "connectDurationMs": c.connect_duration_ms,
                "upload": c.upload,
                "download": c.download,
                "status": c.status,
                "startEpochMs": c.start_epoch_ms,
            })
        })
        .collect();

    let recent_connections_json: Vec<serde_json::Value> = window_conns
        .iter()
        .take(80)
        .map(|c| {
            serde_json::json!({
                "host": redact_sensitive_text(&c.metadata.host),
                "destinationPort": c.metadata.destination_port,
                "network": c.metadata.network,
                "fakeIp": c.metadata.fake_ip,
                "rule": c.rule,
                "rulePayload": redact_sensitive_text(&c.rule_payload),
                "chains": c.chains.iter().map(|ch| redact_sensitive_text(ch)).collect::<Vec<_>>(),
                "effectiveOutbound": redact_sensitive_text(&c.effective_outbound),
                "effectiveProtocol": c.effective_protocol,
                "exitType": c.exit_type,
                "connectDurationMs": c.connect_duration_ms,
                "upload": c.upload,
                "download": c.download,
                "status": c.status,
                "error": c.error.as_deref().map(redact_sensitive_text),
                "coalescedCount": c.coalesced_count.max(1),
                "startEpochMs": c.start_epoch_ms,
            })
        })
        .collect();

    WindowDiagnosticSections {
        carry_over_count,
        carry_over_active_count,
        window_connections: window_connections_total,
        window_tcp,
        window_udp,
        window_failed,
        window_cancelled,
        window_zero_rx,
        window_fake_ip_restored,
        outbound_stats_json,
        top_domains_json,
        carry_over_connections_json,
        failed_connections_json,
        slow_connections_json,
        recent_connections_json,
    }
}

/// Collect a credential-redacted mobile diagnostic slice (`[since_epoch_ms, now]`) preserving
/// visited domains, Fake-IP restorations, matched routing rules, and node names/protocols/latencies.
pub fn android_collect_debug_snapshot_core(
    state_dir: &Path,
    since_epoch_ms: u64,
) -> Result<serde_json::Value, String> {
    android_collect_debug_snapshot_window_core(state_dir, since_epoch_ms, u64::MAX)
}

/// Collect a credential-redacted mobile diagnostic slice (`[since_epoch_ms, until_epoch_ms]`)
/// filtering out pre-existing carry-over active connections from window statistics and isolating
/// TCP handshake percentiles from local `0ms` UDP socket binds.
pub fn android_collect_debug_snapshot_window_core(
    state_dir: &Path,
    since_epoch_ms: u64,
    until_epoch_ms: u64,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    let captured_at_ms = proxy_core::tracker::TelemetryHub::now_ms();
    let debug_mode = ANDROID_DEBUG_LOGGING.load(Ordering::Acquire);
    let until_json = if until_epoch_ms == u64::MAX {
        serde_json::Value::Null
    } else {
        serde_json::json!(until_epoch_ms)
    };

    let live_ctx = {
        let guard = ANDROID_RUNTIME.lock();
        guard.as_ref().map(|rt| {
            #[cfg(unix)]
            let tun_stats = rt
                .fd_bridge
                .as_ref()
                .map(|b| {
                    (
                        b.rx_packets(),
                        b.tx_packets(),
                        b.rx_bytes(),
                        b.tx_bytes(),
                        b.tx_write_drops(),
                        b.is_rx_alive(),
                        b.last_rx_error(),
                    )
                })
                .unwrap_or((0, 0, 0, 0, 0, false, None));
            #[cfg(not(unix))]
            let tun_stats = (0u64, 0u64, 0u64, 0u64, 0u64, false, None::<String>);
            (
                Arc::clone(&rt.engine),
                tun_stats,
                rt.protector.tcp_count(),
                rt.protector.udp_count(),
                rt.protector.fail_count(),
                rt.network_transitions.load(Ordering::Relaxed),
                rt.is_wifi.load(Ordering::Acquire),
                rt.has_ipv6.load(Ordering::Acquire),
                rt.last_network_handle.load(Ordering::Acquire),
            )
        })
    };

    if let Some((
        engine,
        (rx_pkts, tx_pkts, rx_bytes, tx_bytes, tx_write_drops, tun_rx_alive, tun_last_rx_err),
        prot_tcp,
        prot_udp,
        prot_fail,
        network_transitions,
        is_wifi,
        has_ipv6,
        last_network_handle,
    )) = live_ctx
    {
        let hub = engine.hub();
        let router = engine.router();
        sync_delays_from_router(&router);
        let delays_map = collect_delays_map_from_router(&router);
        let eff = router.effective_primary_outbound();
        let active_delay = router.delays().latest_delay(&eff.effective_outbound);

        let (routing_preset, active_profile) = if let Ok(mgr) = engine.ensure_profile_manager() {
            build_redacted_active_profile_summary(&mgr)
        } else if !state_dir.as_os_str().is_empty()
            && let Ok(mgr) = ProfileManager::open_or_init(state_dir)
        {
            build_redacted_active_profile_summary(&mgr)
        } else {
            (None, None)
        };

        let (up_rate, down_rate) = hub
            .latest_traffic_point()
            .map(|p| (p.up, p.down))
            .unwrap_or((0, 0));
        let (up_total, down_total) = hub.totals();
        let dns_snap = router.dns().telemetry_snapshot();
        let cache_hits = dns_snap.cache_hits;
        let resolver_cache_hits = dns_snap.resolver_cache_hits;
        let mut dns_json = serde_json::to_value(dns_snap).unwrap_or_default();
        if let Some(obj) = dns_json.as_object_mut() {
            let cache_key = "cacheHits".to_string();
            let resolver_key = "resolverCacheHits".to_string();
            obj.insert(cache_key, serde_json::json!(cache_hits));
            obj.insert(resolver_key, serde_json::json!(resolver_cache_hits));
        }
        let geodata = engine.geodata_status();

        let conns_meta = hub.diagnostics_in_window_with_meta(
            since_epoch_ms,
            until_epoch_ms,
            proxy_core::tracker::MAX_DEBUG_DIAGNOSTICS,
        );
        let sections = build_window_diagnostic_sections(
            &conns_meta.entries,
            since_epoch_ms,
            until_epoch_ms,
            &delays_map,
        );

        let mut rules_with_hits: Vec<_> = router
            .rules_snapshot()
            .into_iter()
            .filter(|r| r.hits > 0)
            .collect();
        rules_with_hits.sort_by_key(|r| std::cmp::Reverse(r.hits));
        let top_rules_json: Vec<serde_json::Value> = rules_with_hits
            .into_iter()
            .take(25)
            .map(|r| {
                serde_json::json!({
                    "type": r.rule_type,
                    "payload": redact_sensitive_text(&r.payload),
                    "proxy": redact_sensitive_text(&r.proxy),
                    "hits": r.hits,
                })
            })
            .collect();

        let engine_logs_json: Vec<serde_json::Value> = hub
            .logs_in_window(since_epoch_ms, until_epoch_ms, 400)
            .into_iter()
            .map(|e| {
                serde_json::json!({
                    "timestampMs": e.timestamp_ms,
                    "level": e.level,
                    "payload": redact_sensitive_text(&e.payload),
                })
            })
            .collect();

        return Ok(serde_json::json!({
            "ok": true,
            "vpnRunning": true,
            "debugMode": debug_mode,
            "demoActive": engine.demo_info().enabled,
            "capturedAtMs": captured_at_ms,
            "sinceEpochMs": since_epoch_ms,
            "untilEpochMs": until_json,
            "startedAtMs": hub.started_at_ms(),
            "uptimeSecs": hub.uptime_secs(),
            "telemetryParked": hub.is_telemetry_parked(),
            "rssBytes": read_process_rss_bytes(),
            "vmRssBytes": read_process_total_vmrss_bytes(),
            "mode": router.mode().as_str(),
            "routingPreset": routing_preset,
            "effectiveOutbound": redact_sensitive_text(&eff.effective_outbound),
            "effectiveProtocol": eff.effective_protocol,
            "effectiveDelayMs": active_delay,
            "networkTransitions": network_transitions,
            "isWifi": is_wifi,
            "hasIpv6": has_ipv6,
            "lastNetworkHandle": last_network_handle,
            "activeProfile": active_profile,
            "geodata": geodata,
            "traffic": {
                "upRate": up_rate,
                "downRate": down_rate,
                "upTotal": up_total,
                "downTotal": down_total,
                "activeConnections": hub.active_connection_count(),
                "carryOverStreams": sections.carry_over_count,
                "carryOverActiveConnections": sections.carry_over_active_count,
                "totalConnections": hub.total_connections(),
                "establishedConnections": hub.established_connections_total(),
                "failedConnections": hub.failed_connections_total(),
                "cancelledConnections": hub.cancelled_connections_total(),
                "zeroRxClosedConnections": hub.zero_rx_closed_total(),
            },
            "windowSummary": {
                "connections": sections.window_connections,
                "tcpConnections": sections.window_tcp,
                "udpConnections": sections.window_udp,
                "failedConnections": sections.window_failed,
                "cancelledConnections": sections.window_cancelled,
                "zeroRxClosedConnections": sections.window_zero_rx,
                "fakeIpRestoredConnections": sections.window_fake_ip_restored,
                "sampledSnapshots": conns_meta.entries.len(),
                "ringCapacity": conns_meta.ring_capacity,
                "truncated": conns_meta.truncated,
                "ringEvictedInWindow": conns_meta.ring_evicted_in_window,
            },
            "tun": {
                "rxAlive": tun_rx_alive,
                "lastRxError": tun_last_rx_err,
                "rxPackets": rx_pkts,
                "txPackets": tx_pkts,
                "rxBytes": rx_bytes,
                "txBytes": tx_bytes,
                "txWriteDrops": tx_write_drops,
                "protectedTcpSockets": prot_tcp,
                "protectedUdpSockets": prot_udp,
                "protectFailures": prot_fail,
            },
            "dns": dns_json,
            "outboundStats": sections.outbound_stats_json,
            "topDomains": sections.top_domains_json,
            "carryOverConnections": sections.carry_over_connections_json,
            "topRules": top_rules_json,
            "failedConnections": sections.failed_connections_json,
            "slowConnections": sections.slow_connections_json,
            "recentConnections": sections.recent_connections_json,
            "engineLogs": engine_logs_json,
        }));
    }

    let (mode_str, routing_preset, active_profile, geodata) = if !state_dir.as_os_str().is_empty() {
        let gm = GeoDataManager::new(state_dir, Vec::new());
        if let Ok(mgr) = ProfileManager::open_or_init(state_dir) {
            let mode = mgr
                .load_active_config()
                .map(|(cfg, _)| cfg.mode.as_str().to_string())
                .unwrap_or_else(|_| "rule".to_string());
            let (rp, ap) = build_redacted_active_profile_summary(&mgr);
            (mode, rp, ap, Some(gm.status()))
        } else {
            ("rule".to_string(), None, None, Some(gm.status()))
        }
    } else {
        ("rule".to_string(), None, None, None)
    };

    Ok(serde_json::json!({
        "ok": true,
        "vpnRunning": false,
        "debugMode": debug_mode,
        "demoActive": false,
        "capturedAtMs": captured_at_ms,
        "sinceEpochMs": since_epoch_ms,
        "untilEpochMs": until_json,
        "rssBytes": read_process_rss_bytes(),
        "vmRssBytes": read_process_total_vmrss_bytes(),
        "mode": mode_str,
        "routingPreset": routing_preset,
        "activeProfile": active_profile,
        "geodata": geodata,
        "outboundStats": [],
        "topDomains": [],
        "carryOverConnections": [],
        "topRules": [],
        "failedConnections": [],
        "slowConnections": [],
        "recentConnections": [],
        "engineLogs": [],
    }))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeSetDebugLogging(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    enable: jboolean,
) -> jboolean {
    jni_bool_guarded(|| android_set_debug_logging_core(enable == JNI_TRUE))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeCollectDebugSnapshotJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    since_epoch_ms: jlong,
    until_epoch_ms: jlong,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let since_u64 = if since_epoch_ms <= 0 {
            0u64
        } else {
            since_epoch_ms as u64
        };
        let until_u64 = if until_epoch_ms <= 0 {
            u64::MAX
        } else {
            until_epoch_ms as u64
        };
        android_collect_debug_snapshot_window_core(Path::new(dir.trim()), since_u64, until_u64)
    })
}

/// Offline + Live unified website diagnostic (`diagnose_site`) for Android Jetpack Compose.
pub fn android_diagnose_site_core(
    state_dir: &Path,
    target_raw: &str,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);
    if let Some((runtime, engine)) = live_runtime_and_engine() {
        let demo = engine.demo_info();
        let allowed_private = proxy_core::api::demo_allowed_private_addrs(&engine);
        let allowed_private_udp = proxy_core::api::demo_allowed_udp_private_addrs(&engine);
        let fallback_demo_udp = if demo.enabled {
            engine.dns_addr().map(|a| a.to_string())
        } else {
            None
        };
        let router = engine.router();
        let cfg = engine.config_snapshot();
        let extra_ca = engine.extra_ca_der();
        let takeover = proxy_core::probe::SiteTakeoverContext {
            core_running: true,
            sysproxy_enabled: false,
            tun_enabled: engine.is_tun_active() || engine.is_virtual_tun_active(),
            platform_hint: "android".to_string(),
        };
        let report = runtime
            .block_on(proxy_core::probe::diagnose_site_with_udp_allowlist(
                &router,
                &cfg,
                target_raw,
                takeover,
                proxy_core::probe::ProbeOptions {
                    extra_ca_der: &extra_ca,
                    check_udp: true,
                    udp_dns_target: fallback_demo_udp.as_deref(),
                    timeout: Duration::from_secs(5),
                    allow_private_targets: false,
                    allowed_private_addrs: &allowed_private,
                },
                &allowed_private_udp,
            ))
            .map_err(|e| redact_sensitive_text(&e.to_string()))?;
        sync_delays_from_router(&router);
        return Ok(serde_json::json!({
            "ok": true,
            "vpnRunning": true,
            "diagnosis": report,
        }));
    }

    let mgr = ProfileManager::open_or_init(state_dir)
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let (cfg, _) = mgr
        .load_active_config()
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    let saved_sel = mgr.active_selected_groups();
    let (router, _, runtime) = get_or_build_offline_router(&cfg, &saved_sel, Some(state_dir))?;
    let takeover = proxy_core::probe::SiteTakeoverContext {
        core_running: false,
        sysproxy_enabled: false,
        tun_enabled: false,
        platform_hint: "android".to_string(),
    };
    let report = runtime
        .block_on(proxy_core::probe::diagnose_site(
            &router,
            &cfg,
            target_raw,
            takeover,
            proxy_core::probe::ProbeOptions {
                extra_ca_der: &[],
                check_udp: true,
                udp_dns_target: None,
                timeout: Duration::from_secs(5),
                allow_private_targets: false,
                allowed_private_addrs: &[],
            },
        ))
        .map_err(|e| redact_sensitive_text(&e.to_string()))?;
    sync_delays_from_router(&router);
    Ok(serde_json::json!({
        "ok": true,
        "vpnRunning": false,
        "diagnosis": report,
    }))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeDiagnoseSiteJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    target_jstr: JString<'local>,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        let target = jstring_to_rust(env, &target_jstr)?;
        android_diagnose_site_core(Path::new(dir.trim()), &target)
    })
}

/// Offline + Live verified Exit IP & GeoIP probe for the currently active outbound on Android.
/// Routes HTTPS egress checks (`api.ip.sb/geoip`, falling back to `1.1.1.1` / `www.cloudflare.com`
/// trace) directly through the active proxy outbound (or `DIRECT` in Direct/empty mode) with a
/// 30-second per-outbound cache.
pub fn android_probe_exit_ip_core(
    state_dir: &Path,
    force_refresh: bool,
) -> Result<serde_json::Value, String> {
    record_state_dir(state_dir);

    enum ProbeRunner {
        Live(Arc<ManagedRuntime>),
        Offline(Arc<tokio::runtime::Runtime>),
    }

    let (router, mode_str, vpn_running, demo_enabled, extra_ca, runner) =
        if let Some((runtime, engine)) = live_runtime_and_engine() {
            let router = engine.router();
            let mode_str = router.mode().as_str().to_string();
            let demo_enabled = engine.demo_info().enabled;
            let extra_ca = engine.extra_ca_der();
            (
                router,
                mode_str,
                true,
                demo_enabled,
                extra_ca,
                ProbeRunner::Live(runtime),
            )
        } else {
            let mgr = ProfileManager::open_or_init(state_dir)
                .map_err(|e| redact_sensitive_text(&e.to_string()))?;
            let (cfg, _) = mgr
                .load_active_config()
                .map_err(|e| redact_sensitive_text(&e.to_string()))?;
            let saved_sel = mgr.active_selected_groups();
            let mode_str = cfg.mode.as_str().to_string();
            let (router, _, runtime) =
                get_or_build_offline_router(&cfg, &saved_sel, Some(state_dir))?;
            (
                router,
                mode_str,
                false,
                false,
                Vec::new(),
                ProbeRunner::Offline(runtime),
            )
        };

    let now_ms = proxy_core::tracker::TelemetryHub::now_ms();
    let eff = router.effective_primary_outbound();

    if demo_enabled {
        return Ok(serde_json::json!({
            "ok": true,
            "verified": true,
            "demoMode": true,
            "ip": "198.51.100.42",
            "country": "Demo Sandbox",
            "countryCode": "SG",
            "isp": "RustClash Loopback Sandbox",
            "asn": "AS64512",
            "ipType": "Sandbox",
            "latencyMs": 18,
            "outbound": eff.effective_outbound,
            "protocol": eff.effective_protocol,
            "mode": mode_str,
            "vpnRunning": vpn_running,
            "checkedAtMs": now_ms,
            "cached": false,
            "error": serde_json::Value::Null,
        }));
    }

    if eff.effective_outbound.eq_ignore_ascii_case("REJECT")
        || eff.effective_outbound.starts_with("ERROR")
    {
        return Ok(serde_json::json!({
            "ok": true,
            "verified": false,
            "demoMode": false,
            "ip": "--",
            "country": "Blocked",
            "countryCode": "",
            "isp": "",
            "asn": "",
            "ipType": "Blocked",
            "latencyMs": serde_json::Value::Null,
            "outbound": eff.effective_outbound,
            "protocol": eff.effective_protocol,
            "mode": mode_str,
            "vpnRunning": vpn_running,
            "checkedAtMs": now_ms,
            "cached": false,
            "error": format!("Outbound '{}' blocks egress traffic", eff.effective_outbound),
        }));
    }

    let outbound_opt = router.concrete_outbound(&eff.effective_outbound);
    let probe_ref = proxy_core::addr::TargetAddr::new_ip(std::net::IpAddr::from([1, 1, 1, 1]), 443);
    let outbound_ep = outbound_opt
        .as_ref()
        .map(|ob| ob.remote_endpoint(&probe_ref))
        .unwrap_or_default();
    let cache_key = format!(
        "{}:{}:{}:{}",
        vpn_running, mode_str, eff.effective_outbound, outbound_ep
    );
    if !force_refresh
        && let Some((cached_key, ts, mut cached_val)) = ANDROID_EXIT_IP_CACHE.lock().clone()
        && cached_key == cache_key
        && ts.elapsed() < Duration::from_secs(30)
    {
        if let Some(obj) = cached_val.as_object_mut() {
            obj.insert("cached".to_string(), serde_json::Value::Bool(true));
        }
        return Ok(cached_val);
    }

    let Some(outbound) = outbound_opt else {
        return Ok(serde_json::json!({
            "ok": true,
            "verified": false,
            "demoMode": false,
            "ip": "--",
            "country": "",
            "countryCode": "",
            "isp": "",
            "asn": "",
            "ipType": "Unknown",
            "latencyMs": serde_json::Value::Null,
            "outbound": eff.effective_outbound,
            "protocol": eff.effective_protocol,
            "mode": mode_str,
            "vpnRunning": vpn_running,
            "checkedAtMs": now_ms,
            "cached": false,
            "error": format!("Outbound '{}' is not available", eff.effective_outbound),
        }));
    };

    let probe_start = Instant::now();
    let probe_fut = async {
        tokio::time::timeout(
            Duration::from_millis(6500),
            proxy_core::probe::probe_exit_ip_via_outbound(outbound.as_ref(), &extra_ca),
        )
        .await
        .ok()
        .flatten()
    };
    let probe_res = match runner {
        ProbeRunner::Live(runtime) => runtime.block_on(probe_fut),
        ProbeRunner::Offline(runtime) => runtime.block_on(probe_fut),
    };

    if let Some(probe) = probe_res {
        let latency_ms = probe_start.elapsed().as_millis() as u64;
        let fresh_now = proxy_core::tracker::TelemetryHub::now_ms();
        let payload = serde_json::json!({
            "ok": true,
            "verified": true,
            "demoMode": false,
            "ip": probe.ip,
            "country": probe.country,
            "countryCode": probe.country_code,
            "isp": probe.isp,
            "asn": probe.asn,
            "ipType": probe.ip_type,
            "latencyMs": latency_ms,
            "outbound": eff.effective_outbound,
            "protocol": eff.effective_protocol,
            "mode": mode_str,
            "vpnRunning": vpn_running,
            "checkedAtMs": fresh_now,
            "cached": false,
            "error": serde_json::Value::Null,
        });
        *ANDROID_EXIT_IP_CACHE.lock() = Some((cache_key, Instant::now(), payload.clone()));
        return Ok(payload);
    }

    Ok(serde_json::json!({
        "ok": true,
        "verified": false,
        "demoMode": false,
        "ip": "--",
        "country": "",
        "countryCode": "",
        "isp": "",
        "asn": "",
        "ipType": "Unknown",
        "latencyMs": serde_json::Value::Null,
        "outbound": eff.effective_outbound,
        "protocol": eff.effective_protocol,
        "mode": mode_str,
        "vpnRunning": vpn_running,
        "checkedAtMs": proxy_core::tracker::TelemetryHub::now_ms(),
        "cached": false,
        "error": "Exit IP probe timed out or destination unreachable",
    }))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_rustclashlabs_rustclash_vpn_NativeBridge_nativeProbeExitIpJson<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    state_dir_jstr: JString<'local>,
    force_refresh: jboolean,
) -> jstring {
    jni_json_guarded(env, |env| {
        ensure_tracing_initialized();
        let dir = jstring_to_rust(env, &state_dir_jstr)?;
        android_probe_exit_ip_core(Path::new(dir.trim()), force_refresh == JNI_TRUE)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_core::{
        profile::ProfileSettingsPatch,
        tracker::{ConnectionMetadata, ConnectionSnapshot},
    };

    #[allow(clippy::too_many_arguments)]
    fn sample_conn(
        id: &str,
        network: &str,
        host: &str,
        outbound: &str,
        start_epoch_ms: u64,
        end_epoch_ms: Option<u64>,
        connect_duration_ms: Option<u64>,
        upload: u64,
        download: u64,
        fake_ip: Option<&str>,
        status: &str,
        error: Option<&str>,
    ) -> ConnectionSnapshot {
        ConnectionSnapshot {
            id: id.to_string(),
            metadata: ConnectionMetadata {
                id: id.to_string(),
                network: network.to_string(),
                inbound_type: "TUN".to_string(),
                source: "198.18.0.1:54321".to_string(),
                destination_ip: None,
                destination_port: 443,
                host: host.to_string(),
                fake_ip: fake_ip.map(ToOwned::to_owned),
                process: None,
                sniffed: false,
            },
            upload,
            download,
            start_epoch_ms,
            chains: vec![outbound.to_string(), "PROXY".to_string()],
            rule: "GEOSITE".to_string(),
            rule_payload: "geolocation-!cn".to_string(),
            effective_outbound: outbound.to_string(),
            effective_protocol: "AnyTLS".to_string(),
            exit_type: "PROXY".to_string(),
            remote_endpoint: "***REDACTED***:443".to_string(),
            status: status.to_string(),
            error: error.map(ToOwned::to_owned),
            end_epoch_ms,
            connect_duration_ms,
            coalesced_count: 1,
        }
    }

    #[test]
    fn window_diagnostic_sections_filters_carry_over_and_isolates_tcp_handshakes() {
        let conns = vec![
            sample_conn(
                "carry-active",
                "tcp",
                "keepalive.example.com",
                "Node-HK",
                1_000,
                None,
                Some(950),
                1_024,
                2_048,
                None,
                "active",
                None,
            ),
            sample_conn(
                "carry-failed-in-window",
                "tcp",
                "api.example.com",
                "Node-HK",
                1_500,
                Some(3_200),
                None,
                0,
                0,
                None,
                "failed",
                Some("Sub (203.0.113.124) reset"),
            ),
            sample_conn(
                "win-udp",
                "udp",
                "quic.example.com",
                "Node-HK",
                2_500,
                None,
                Some(0),
                120,
                240,
                None,
                "active",
                None,
            ),
            sample_conn(
                "win-tcp",
                "tcp",
                "video.example.com",
                "Node-HK",
                3_000,
                Some(4_100),
                Some(185),
                500,
                0,
                Some("198.18.0.42"),
                "closed",
                None,
            ),
            sample_conn(
                "win-cancelled",
                "tcp",
                "aborted.example.com",
                "Node-HK",
                3_200,
                Some(3_250),
                None,
                0,
                0,
                None,
                "closed",
                None,
            ),
            sample_conn(
                "after-window",
                "tcp",
                "late.example.com",
                "Node-HK",
                6_000,
                Some(6_100),
                Some(40),
                10,
                10,
                None,
                "failed",
                Some("post-window error"),
            ),
        ];

        let mut delays = HashMap::new();
        delays.insert("Node-HK".to_string(), 88);

        let sec = build_window_diagnostic_sections(&conns, 2_000, 5_000, &delays);
        assert_eq!(sec.carry_over_count, 2);
        assert_eq!(sec.window_connections, 3);
        assert_eq!(sec.window_tcp, 2);
        assert_eq!(sec.window_udp, 1);
        assert_eq!(sec.window_cancelled, 1);
        assert_eq!(sec.window_zero_rx, 1);
        assert_eq!(sec.window_fake_ip_restored, 1);
        assert_eq!(sec.window_failed, 1);

        assert_eq!(sec.outbound_stats_json.len(), 1);
        let ob = &sec.outbound_stats_json[0];
        assert_eq!(ob["outbound"], "Node-HK");
        assert_eq!(ob["connections"], 3);
        assert_eq!(ob["cancelled"], 1);
        assert_eq!(ob["handshakeSamples"], 1);
        assert_eq!(ob["handshakeP50Ms"], 185);
        assert_eq!(ob["handshakeP95Ms"], 185);
        assert_eq!(ob["handshakeMaxMs"], 185);
        assert_eq!(ob["latestProbeDelayMs"], 88);

        assert_eq!(sec.slow_connections_json.len(), 1);
        assert_eq!(sec.slow_connections_json[0]["host"], "video.example.com");

        assert_eq!(sec.failed_connections_json.len(), 1);
        assert_eq!(sec.failed_connections_json[0]["host"], "api.example.com");
        let err_str = sec.failed_connections_json[0]["error"]
            .as_str()
            .unwrap_or_default();
        assert!(!err_str.contains("203.0.113.124"));
        assert!(err_str.contains("***REDACTED***"));
    }

    static UNIT_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn redacted_active_profile_summary_masks_subscription_host_and_sub_title() {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();
        let tmp_dir =
            std::env::temp_dir().join(format!("rustclash-jni-redaction-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");

        let mgr = ProfileManager::open_or_init(&tmp_dir).expect("open ProfileManager");
        let starter_id = mgr.active_profile_id();
        let (_, starter_summary) = build_redacted_active_profile_summary(&mgr);
        let starter_json = starter_summary.expect("active starter summary");
        assert!(starter_json["subscriptionHost"].is_null());

        mgr.update_profile_settings(
            &starter_id,
            ProfileSettingsPatch {
                name: Some("Sub (203.0.113.124)".to_string()),
                auto_update_interval_secs: None,
            },
        )
        .expect("rename starter profile");

        let snap = android_collect_debug_snapshot_window_core(&tmp_dir, 1_000, 4_000)
            .expect("collect offline window snapshot");
        assert_eq!(snap["sinceEpochMs"], 1_000);
        assert_eq!(snap["untilEpochMs"], 4_000);
        assert_eq!(snap["activeProfile"]["name"], "Sub (***REDACTED***)");
        assert!(!snap.to_string().contains("203.0.113.124"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn start_android_vpn_with_options_syncs_ipv6_and_flush_dns_clears_cache() {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();
        let tmp_dir =
            std::env::temp_dir().join(format!("rustclash-jni-ipv6-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");
        let protector = Arc::new(CallbackSocketProtector::counting("unit-protect", false));

        // Starter YAML defaults `dns.ipv6` to `false`; enabling Dual-Stack (`enable_ipv6 = true`)
        // must sync both `cfg.tun.ipv6` and `cfg.dns.ipv6` to `true`.
        let starter_yaml = ClashConfig::default_starter_yaml();
        let starter_cfg = ClashConfig::from_yaml_str(&starter_yaml).unwrap();
        assert!(!starter_cfg.dns.ipv6);

        let res_v6 = start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            Some(&tmp_dir),
            "",
            false,
            true,
            Arc::clone(&protector),
        )
        .expect("start_android_vpn_with_options ipv6=true");
        assert_eq!(res_v6["ok"], true);

        let (_, engine_v6) = live_runtime_and_engine().expect("live engine v6");
        let cfg_v6 = engine_v6.config_snapshot();
        assert!(cfg_v6.tun.ipv6);
        assert!(cfg_v6.dns.ipv6);
        assert!(engine_v6.router().dns().ipv6_enabled());

        let live_snap = android_collect_debug_snapshot_window_core(&tmp_dir, 0, u64::MAX)
            .expect("collect live window snapshot");
        let snake_hits = live_snap["dns"]["resolver_cache_hits"].as_u64();
        let camel_hits = live_snap["dns"]["resolverCacheHits"].as_u64();
        assert!(snake_hits.is_some());
        assert_eq!(camel_hits, snake_hits);
        drop(engine_v6);

        // Also verify raw YAML (`state_dir = None`) syncs `dns.ipv6` when `enable_ipv6 = true`.
        let yaml = "mixed-port: 0\ndns:\n  enable: true\n  ipv6: false\n  listen: 127.0.0.1:0";
        let res_raw = start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            None,
            yaml,
            false,
            true,
            Arc::clone(&protector),
        )
        .expect("start_android_vpn_with_options raw ipv6=true");
        assert_eq!(res_raw["ok"], true);
        let (_, engine_raw) = live_runtime_and_engine().expect("live raw engine");
        let cfg_raw = engine_raw.config_snapshot();
        assert!(cfg_raw.tun.ipv6);
        assert!(cfg_raw.dns.ipv6);
        assert!(engine_raw.router().dns().ipv6_enabled());
        drop(engine_raw);

        // Restarting with `enable_ipv6 = false` forces both `tun.ipv6` and `dns.ipv6` to `false`.
        let res = start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            Some(&tmp_dir),
            "",
            false,
            false,
            protector,
        )
        .expect("start_android_vpn_with_options");
        assert_eq!(res["ok"], true);

        let (_, engine) = live_runtime_and_engine().expect("live engine running");
        let cfg = engine.config_snapshot();
        assert!(!cfg.tun.ipv6);
        assert!(!cfg.dns.ipv6);
        assert!(!engine.router().dns().ipv6_enabled());

        let cache_file = tmp_dir.join("fake_ip_cache.json");
        std::fs::write(&cache_file, b"{}").expect("seed dummy fake_ip_cache.json");
        let epoch_before = engine.router().epoch();
        assert!(android_flush_dns_core());
        assert!(engine.router().epoch() > epoch_before);
        assert!(!cache_file.exists());

        drop(engine);
        assert!(stop_android_vpn_core());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn live_snapshot_uses_in_memory_config_and_tracks_revisions() {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();
        let tmp_dir =
            std::env::temp_dir().join(format!("rustclash-jni-mem-snap-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");
        let protector = Arc::new(CallbackSocketProtector::counting("unit-protect", false));

        let res = start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            Some(&tmp_dir),
            "",
            false,
            true,
            protector,
        )
        .expect("start_android_vpn_with_options");
        assert_eq!(res["ok"], true);

        let (_, engine) = live_runtime_and_engine().expect("live engine running");
        let mgr = engine.ensure_profile_manager().expect("profile manager");
        let yaml_path = mgr.active_profile_path();
        assert!(yaml_path.exists());

        // Remove on-disk YAML temporarily to prove `android_node_manager_snapshot_core`
        // reads strictly from the live in-memory `ClashConfig` without touching disk!
        let backup_bytes = std::fs::read(&yaml_path).expect("read active yaml");
        std::fs::remove_file(&yaml_path).expect("remove active yaml");

        let snap1 = android_node_manager_snapshot_core(&tmp_dir).expect("in-memory live snapshot");
        let status1 = android_status_json_core();
        assert_eq!(snap1["ok"], true);
        assert_eq!(snap1["vpnRunning"], true);
        assert_eq!(snap1["routerEpoch"], status1["routerEpoch"]);
        assert_eq!(snap1["delaysRevision"], status1["delaysRevision"]);

        // Recording a delay bumps `delaysRevision` in both lightweight status and full snapshot
        let prev_rev = status1["delaysRevision"].as_u64().unwrap_or(0);
        engine.router().delays().record("DIRECT", 12);
        let status2 = android_status_json_core();
        assert!(status2["delaysRevision"].as_u64().unwrap_or(0) > prev_rev);

        std::fs::write(&yaml_path, &backup_bytes).expect("restore active yaml");
        drop(mgr);
        drop(engine);
        assert!(stop_android_vpn_core());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn network_handoff_with_caps_tracks_cellular_baseline_wifi_handoff_and_ipv6_loss() {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();
        let tmp_dir =
            std::env::temp_dir().join(format!("rustclash-jni-net-caps-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");
        let protector = Arc::new(CallbackSocketProtector::counting("unit-protect", false));

        let res = start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            Some(&tmp_dir),
            "",
            false,
            true,
            protector,
        )
        .expect("start_android_vpn_with_options");
        assert_eq!(res["ok"], true);

        // 1. Initial Cellular baseline (handle=101, is_wifi=false, has_ipv6=true):
        //    records true transport & IPv6 state without counting a synthetic transition.
        let base_rep = notify_android_network_changed_with_caps_core(101, false, true)
            .expect("active runtime on initial cellular baseline");
        assert!(!base_rep.dns_cache_flushed);
        let status_cell = android_status_json_core();
        assert_eq!(status_cell["networkTransitions"], 0);
        assert_eq!(status_cell["isWifi"], false);
        assert_eq!(status_cell["hasIpv6"], true);

        // 2. Handoff to IPv4-only Wi-Fi (handle=202, is_wifi=true, has_ipv6=false):
        //    increments networkTransitions to 1, flushes DNS/sockets, updates isWifi & hasIpv6.
        let wifi_rep = notify_android_network_changed_with_caps_core(202, true, false)
            .expect("active runtime on wifi handoff");
        assert!(wifi_rep.dns_cache_flushed);
        let status_wifi = android_status_json_core();
        assert_eq!(status_wifi["networkTransitions"], 1);
        assert_eq!(status_wifi["isWifi"], true);
        assert_eq!(status_wifi["hasIpv6"], false);

        let snap = android_collect_debug_snapshot_window_core(&tmp_dir, 0, u64::MAX)
            .expect("collect live window snapshot");
        assert_eq!(snap["networkTransitions"], 1);
        assert_eq!(snap["isWifi"], true);
        assert_eq!(snap["hasIpv6"], false);
        assert_eq!(snap["lastNetworkHandle"], 202);

        // 3. Gaining IPv6 on same Wi-Fi handle (202, true, true) flushes single-stack DNS cache without tearing down IPv4 sessions
        let gain_v6 = notify_android_network_changed_with_caps_core(202, true, true)
            .expect("active runtime on ipv6 gain");
        assert!(gain_v6.dns_cache_flushed);
        assert_eq!(gain_v6.closed_active_connections, 0);
        let status_v6 = android_status_json_core();
        assert_eq!(status_v6["networkTransitions"], 1);
        assert_eq!(status_v6["hasIpv6"], true);

        // 4. Losing IPv6 on same Wi-Fi handle (202, true, false) flushes stale IPv6 state without bumping transitions
        let lose_v6 = notify_android_network_changed_with_caps_core(202, true, false)
            .expect("active runtime on ipv6 loss");
        assert!(lose_v6.dns_cache_flushed);
        let status_no_v6 = android_status_json_core();
        assert_eq!(status_no_v6["networkTransitions"], 1);
        assert_eq!(status_no_v6["hasIpv6"], false);

        assert!(stop_android_vpn_core());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn window_diagnostic_sections_weights_coalesced_failed_connections() {
        let mut coalesced = sample_conn(
            "burst-fail",
            "tcp",
            "api.openai.com",
            "Node-SG",
            2_500,
            Some(2_900),
            None,
            0,
            0,
            Some("198.18.0.42"),
            "failed",
            Some("connection reset by peer"),
        );
        coalesced.coalesced_count = 4;

        let sec = build_window_diagnostic_sections(&[coalesced], 2_000, 5_000, &HashMap::new());
        assert_eq!(sec.window_connections, 4);
        assert_eq!(sec.window_tcp, 4);
        assert_eq!(sec.window_udp, 0);
        assert_eq!(sec.window_failed, 4);
        assert_eq!(sec.window_fake_ip_restored, 4);

        assert_eq!(sec.outbound_stats_json.len(), 1);
        assert_eq!(sec.outbound_stats_json[0]["connections"], 4);
        assert_eq!(sec.outbound_stats_json[0]["failures"], 4);

        assert_eq!(sec.top_domains_json.len(), 1);
        assert_eq!(sec.top_domains_json[0]["connections"], 4);
        assert_eq!(sec.top_domains_json[0]["failures"], 4);

        assert_eq!(sec.failed_connections_json.len(), 1);
        assert_eq!(sec.failed_connections_json[0]["coalescedCount"], 4);

        assert_eq!(sec.recent_connections_json.len(), 1);
        assert_eq!(sec.recent_connections_json[0]["coalescedCount"], 4);
    }

    #[test]
    fn ipv6_gain_on_same_network_handle_flushes_dns_without_closing_active_connections() {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();
        let tmp_dir =
            std::env::temp_dir().join(format!("rustclash-jni-ipv6-gain-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");
        let protector = Arc::new(CallbackSocketProtector::counting("unit-protect", false));

        let res = start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            Some(&tmp_dir),
            "",
            false,
            true,
            protector,
        )
        .expect("start_android_vpn_with_options");
        assert_eq!(res["ok"], true);

        // Establish IPv4-only Wi-Fi baseline on handle 303.
        let base_rep = notify_android_network_changed_with_caps_core(303, true, false)
            .expect("active runtime on baseline");
        assert!(!base_rep.dns_cache_flushed);

        let (_, engine) = live_runtime_and_engine().expect("live engine");
        let target = proxy_core::addr::TargetAddr::new_domain("ipv4.example.com", 443).unwrap();
        let active_conn = engine.hub().register_connection(
            "TUN(smoltcp)",
            "tcp",
            None,
            &target,
            None,
            "MATCH",
            "",
            vec!["DIRECT".to_string()],
        );
        active_conn.mark_established();
        assert_eq!(engine.hub().active_connection_count(), 1);

        // SLAAC Router Advertisement arrives on the same handle (has_ipv6: false -> true):
        // DNS cache must flush while preserving healthy IPv4 connections.
        let gain_rep = notify_android_network_changed_with_caps_core(303, true, true)
            .expect("active runtime on ipv6 gain");
        assert!(gain_rep.dns_cache_flushed);
        assert_eq!(gain_rep.closed_active_connections, 0);
        assert_eq!(gain_rep.reset_udp_nat_sessions, 0);
        assert_eq!(gain_rep.evicted_tls_sessions, 0);
        assert_eq!(engine.hub().active_connection_count(), 1);
        assert!(!active_conn.is_closed());
        assert!(
            engine
                .hub()
                .recent_logs()
                .iter()
                .any(|e| e.payload.contains("Android link gained global IPv6 (handle 303, wifi=true): flushed single-stack DNS cache"))
        );

        engine.hub().unregister_connection(&active_conn.id);
        drop(active_conn);
        drop(engine);
        assert!(stop_android_vpn_core());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn window_diagnostic_sections_preserves_high_bandwidth_single_conn_domain_and_reports_carry_over_streams()
     {
        let since_ms = 10_000u64;
        let until_ms = 20_000u64;
        let mut conns = Vec::new();

        // 25 chatty 100-byte domains (conns = 5..=29)
        for i in 0..25usize {
            let host = format!("chatty-{i:02}.example.com");
            let mut c = sample_conn(
                &format!("chatty-{i:02}"),
                "tcp",
                &host,
                "Node-HK",
                since_ms + 100 + i as u64,
                Some(since_ms + 500 + i as u64),
                Some(42),
                60,
                40,
                None,
                "closed",
                None,
            );
            c.coalesced_count = (29 - i) as u64;
            conns.push(c);
        }

        // 8 additional tiny single-connection domains so total unique window domains > 30 (34 total)
        for i in 0..8usize {
            let host = format!("tiny-{i:02}.example.net");
            conns.push(sample_conn(
                &format!("tiny-{i:02}"),
                "tcp",
                &host,
                "DIRECT",
                since_ms + 2_000 + i as u64,
                Some(since_ms + 2_100 + i as u64),
                Some(15),
                10,
                10,
                None,
                "closed",
                None,
            ));
        }

        // 1 single-connection (conns=1) 80 MB heavy upload domain on DIRECT
        let upload_80mb = 80u64 * 1024 * 1024;
        let mut heavy_upload = sample_conn(
            "heavy-upload-1",
            "tcp",
            "upos-sz-upcdn.bilivideo.com",
            "DIRECT",
            since_ms + 3_000,
            Some(since_ms + 8_000),
            Some(28),
            upload_80mb,
            4_096,
            None,
            "closed",
            None,
        );
        heavy_upload.rule = "GeoSite".to_string();
        heavy_upload.rule_payload = "cn".to_string();
        conns.push(heavy_upload);

        // 2 carry-over (start_epoch_ms < since_epoch_ms) high-traffic streams + 1 pre-window already-closed stream
        let mut carry_dl = sample_conn(
            "carry-heavy-dl",
            "tcp",
            "rr1---sn-video.googlevideo.com?token=SECRET_CARRY_HOST_TOKEN",
            "Sub (203.0.113.124)",
            2_000,
            None,
            Some(55),
            512 * 1024,
            38 * 1024 * 1024,
            None,
            "active",
            None,
        );
        carry_dl.rule = "GeoSite".to_string();
        carry_dl.rule_payload = "password=SECRET_RULE_PASS_999".to_string();
        conns.push(carry_dl);

        let mut carry_ul = sample_conn(
            "carry-heavy-ul",
            "udp",
            "live-push.bilivideo.com",
            "DIRECT",
            4_500,
            Some(since_ms + 1_200),
            None,
            15 * 1024 * 1024,
            2 * 1024 * 1024,
            None,
            "closed",
            None,
        );
        carry_ul.rule = "GeoSite".to_string();
        carry_ul.rule_payload = "cn".to_string();
        conns.push(carry_ul);

        // Pre-window closed connection (end < since_ms) should NOT be counted in carryOverConnections
        conns.push(sample_conn(
            "pre-window-expired",
            "tcp",
            "expired.example.org",
            "DIRECT",
            1_000,
            Some(since_ms - 500),
            Some(20),
            99 * 1024 * 1024,
            0,
            None,
            "closed",
            None,
        ));

        let sec = build_window_diagnostic_sections(&conns, since_ms, until_ms, &HashMap::new());

        // 1. Verify topDomains caps at 30 max and includes the conns=1 80 MB upload domain
        assert_eq!(sec.top_domains_json.len(), 30);
        let heavy_dom = sec
            .top_domains_json
            .iter()
            .find(|d| d["host"] == "upos-sz-upcdn.bilivideo.com")
            .expect("80 MB conns=1 upload domain must appear in topDomains");
        assert_eq!(heavy_dom["connections"], 1);
        assert_eq!(heavy_dom["uploadBytes"], upload_80mb);
        assert_eq!(heavy_dom["downloadBytes"], 4_096);
        assert_eq!(heavy_dom["primaryOutbound"], "DIRECT");
        assert_eq!(heavy_dom["primaryRule"], "GeoSite,cn");
        // And it should be the very first entry (#21, index 20) among the top-10-by-bytes additions!
        assert_eq!(
            sec.top_domains_json[20]["host"],
            "upos-sz-upcdn.bilivideo.com"
        );

        // 2. Verify carryOverConnections reports the 2 overlapping carry-over streams sorted by total bytes desc, with redaction
        assert_eq!(sec.carry_over_count, 2);
        assert_eq!(sec.carry_over_active_count, 1);
        assert_eq!(sec.carry_over_connections_json.len(), 2);

        let first_carry = &sec.carry_over_connections_json[0];
        assert_eq!(first_carry["port"], 443);
        assert_eq!(first_carry["network"], "tcp");
        assert_eq!(first_carry["status"], "active");
        assert_eq!(first_carry["uploadBytes"], 512 * 1024);
        assert_eq!(first_carry["downloadBytes"], 38 * 1024 * 1024);
        assert_eq!(first_carry["ageMs"], until_ms - 2_000);
        assert_eq!(first_carry["effectiveOutbound"], "Sub (***REDACTED***)");
        let first_host = first_carry["host"].as_str().unwrap_or_default();
        let first_rule = first_carry["rule"].as_str().unwrap_or_default();
        assert!(!first_host.contains("SECRET_CARRY_HOST_TOKEN"));
        assert!(!first_rule.contains("SECRET_RULE_PASS_999"));
        assert!(first_rule.contains("***REDACTED***"));

        let second_carry = &sec.carry_over_connections_json[1];
        assert_eq!(second_carry["host"], "live-push.bilivideo.com");
        assert_eq!(second_carry["port"], 443);
        assert_eq!(second_carry["network"], "udp");
        assert_eq!(second_carry["status"], "closed");
        assert_eq!(second_carry["rule"], "GeoSite,cn");
        assert_eq!(second_carry["effectiveOutbound"], "DIRECT");
        assert_eq!(second_carry["uploadBytes"], 15 * 1024 * 1024);
        assert_eq!(second_carry["downloadBytes"], 2 * 1024 * 1024);
        assert_eq!(second_carry["ageMs"], (since_ms + 1_200) - 4_500);
    }

    #[test]
    fn carry_over_closed_stream_reports_actual_lifetime_and_clamps_to_window_end() {
        let since_ms = 1_763_600_000_000u64;
        let until_ms = since_ms + 3_600_000; // 1-hour slice

        let conns = vec![
            // Short-lived stream that started 200ms before slice start and closed 2s into slice:
            // must report 2_200ms lifetime, NOT 3_600_200ms (~1h).
            sample_conn(
                "carry-short-closed",
                "tcp",
                "wetype.weixin.qq.com",
                "DIRECT",
                since_ms - 200,
                Some(since_ms + 2_000),
                Some(35),
                3_072,
                522,
                None,
                "closed",
                None,
            ),
            // Closed stream whose recorded end_epoch_ms slightly trails until_ms: clamped to until_ms.
            sample_conn(
                "carry-closed-after-until",
                "udp",
                "cdn.ldstatic.com",
                "PROXY",
                since_ms - 5_000,
                Some(until_ms + 4_000),
                Some(80),
                10_000,
                20_000,
                None,
                "closed",
                None,
            ),
            // Closed stream missing end_epoch_ms safely falls back to until_ms - start_epoch_ms.
            sample_conn(
                "carry-closed-no-end",
                "tcp",
                "fallback.example.com",
                "DIRECT",
                since_ms - 1_000,
                None,
                Some(40),
                1_000,
                1_000,
                None,
                "closed",
                None,
            ),
            // Active stream reports full live age at slice end.
            sample_conn(
                "carry-active-long",
                "tcp",
                "mtalk.google.com",
                "PROXY",
                since_ms - 30_000,
                None,
                Some(90),
                4_000,
                4_000,
                None,
                "active",
                None,
            ),
        ];

        let sec = build_window_diagnostic_sections(&conns, since_ms, until_ms, &HashMap::new());
        assert_eq!(sec.carry_over_count, 4);
        assert_eq!(sec.carry_over_active_count, 1);

        let age_for = |host: &str| {
            sec.carry_over_connections_json
                .iter()
                .find(|entry| entry["host"] == host)
                .and_then(|entry| entry["ageMs"].as_u64())
                .unwrap_or_else(|| panic!("missing carry-over entry for {host}"))
        };

        assert_eq!(age_for("wetype.weixin.qq.com"), 2_200);
        assert_eq!(age_for("cdn.ldstatic.com"), until_ms - (since_ms - 5_000));
        assert_eq!(
            age_for("fallback.example.com"),
            until_ms - (since_ms - 1_000)
        );
        assert_eq!(age_for("mtalk.google.com"), until_ms - (since_ms - 30_000));
    }

    #[test]
    fn local_only_sanitizes_dns_listen_and_offline_flush_dns_removes_persisted_fake_ip_cache() {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();

        let mut exposed_cfg =
            ClashConfig::from_yaml_str(&ClashConfig::default_starter_yaml()).unwrap();
        exposed_cfg.dns.listen = "0.0.0.0:5353".to_string();
        exposed_cfg.external_controller = "0.0.0.0:9090".to_string();
        assert!(needs_local_only_sanitization(&exposed_cfg));
        enforce_android_local_only_config(&mut exposed_cfg);
        assert_eq!(exposed_cfg.dns.listen, "127.0.0.1:0");
        assert_eq!(exposed_cfg.external_controller, "127.0.0.1:0");
        assert!(!needs_local_only_sanitization(&exposed_cfg));

        let tmp_dir = std::env::temp_dir().join(format!(
            "rustclash-jni-offline-flush-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");
        let _ = android_node_manager_snapshot_core(&tmp_dir).expect("offline snapshot caches dir");
        clear_offline_router_cache();

        let cache_file = tmp_dir.join("fake_ip_cache.json");
        std::fs::write(&cache_file, b"{\"entries\":[]}").expect("write fake_ip_cache.json");
        assert!(cache_file.exists());
        assert!(android_flush_dns_core());
        assert!(!cache_file.exists());
        assert!(!android_flush_dns_core());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn two_step_break_before_make_handoff_and_zero_probe_delay_handling() {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();
        OFFLINE_DELAY_CACHE.lock().clear();

        let tmp_dir = std::env::temp_dir().join(format!(
            "rustclash-jni-two-step-handoff-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");
        let protector = Arc::new(CallbackSocketProtector::counting("unit-protect", false));

        let res = start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            Some(&tmp_dir),
            "",
            false,
            true,
            protector,
        )
        .expect("start_android_vpn_with_options");
        assert_eq!(res["ok"], true);

        // 0. Offline boot notification before any active network arrives must not establish baseline
        let boot_offline =
            notify_android_network_changed_with_caps_core(0, false, false).expect("offline call");
        assert!(!boot_offline.dns_cache_flushed);
        assert_eq!(android_status_json_core()["networkTransitions"], 0);

        // 1. Initial Wi-Fi baseline (202, wifi=true, ipv6=true) -> 0 transitions
        let base_wifi = notify_android_network_changed_with_caps_core(202, true, true)
            .expect("initial wifi baseline");
        assert!(!base_wifi.dns_cache_flushed);
        assert_eq!(android_status_json_core()["networkTransitions"], 0);

        // 2. Break-before-make step 1: Wi-Fi lost (0, false, false) tears down dead sockets immediately
        //    WITHOUT bumping networkTransitions yet.
        let lost_rep =
            notify_android_network_changed_with_caps_core(0, false, false).expect("net_lost call");
        assert!(lost_rep.dns_cache_flushed);
        assert_eq!(android_status_json_core()["networkTransitions"], 0);

        // 3. Break-before-make step 2: Cellular arrives 370ms later (101, wifi=false, ipv6=true)
        //    -> bumps networkTransitions to 1 (single physical handoff, not 2!).
        let cell_rep = notify_android_network_changed_with_caps_core(101, false, true)
            .expect("cellular replacement");
        assert!(cell_rep.dns_cache_flushed);
        let st = android_status_json_core();
        assert_eq!(st["networkTransitions"], 1);
        assert_eq!(st["isWifi"], false);
        assert_eq!(st["hasIpv6"], true);

        // 4. Verify `sync_delays_from_router` preserves positive cached delay when a probe times out (`0`)
        let (_, engine) = live_runtime_and_engine().expect("live engine");
        engine.router().delays().record("DIRECT", 42);
        sync_delays_from_router(&engine.router());
        assert_eq!(OFFLINE_DELAY_CACHE.lock().get("DIRECT").copied(), Some(42));

        engine.router().delays().record_failure("DIRECT");
        sync_delays_from_router(&engine.router());
        assert_eq!(
            OFFLINE_DELAY_CACHE.lock().get("DIRECT").copied(),
            Some(42),
            "transient 0ms probe failure must not clobber positive cached latency"
        );
        drop(engine);

        // 5. Verify `build_window_diagnostic_sections` maps `0` probe delay to JSON `null` (`N/A`)
        let conn = sample_conn(
            "probe-zero",
            "tcp",
            "www.google-analytics.com",
            "Node-HK",
            2_500,
            Some(2_800),
            Some(140),
            512,
            2_048,
            Some("198.18.0.77"),
            "closed",
            None,
        );
        let mut delays = HashMap::new();
        delays.insert("Node-HK".to_string(), 0);
        let sec = build_window_diagnostic_sections(&[conn], 2_000, 5_000, &delays);
        assert_eq!(sec.outbound_stats_json.len(), 1);
        assert!(
            sec.outbound_stats_json[0]["latestProbeDelayMs"].is_null(),
            "failed probe delay (0) must serialize as null rather than 0ms"
        );

        assert!(stop_android_vpn_core());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn live_profile_mutations_preserve_android_ipv6_dns_setting() {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();

        let tmp_dir =
            std::env::temp_dir().join(format!("rustclash-jni-live-ipv6-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");
        let protector = Arc::new(CallbackSocketProtector::counting("unit-protect-v6", false));

        let res = start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            Some(&tmp_dir),
            "",
            false,
            true,
            protector,
        )
        .expect("start_android_vpn_with_options with enable_ipv6=true");
        assert_eq!(res["ok"], true);

        let (_, engine) = live_runtime_and_engine().expect("live engine");
        assert!(engine.config_snapshot().tun.ipv6);
        assert!(engine.config_snapshot().dns.ipv6);

        // 1. Live share-URI import (whose default profile YAML has dns.ipv6=false) must keep dns.ipv6=true.
        let import_res =
            android_import_unified_core(&tmp_dir, "socks5://127.0.0.1:1080#LocalSocks", true, true)
                .expect("live unified import");
        assert_eq!(import_res["ok"], true);
        assert!(engine.config_snapshot().tun.ipv6);
        assert!(
            engine.config_snapshot().dns.ipv6,
            "live URI import must preserve Android VPN dns.ipv6=true"
        );

        // 2. Switching routing presets live must also preserve dns.ipv6=true.
        let preset_res =
            android_set_routing_preset_core(&tmp_dir, "global").expect("live set routing preset");
        assert_eq!(preset_res["ok"], true);
        assert!(
            engine.config_snapshot().dns.ipv6,
            "live routing preset switch must preserve Android VPN dns.ipv6=true"
        );

        // 3. Saving custom rules live must preserve dns.ipv6=true.
        let rules_res = android_save_custom_rules_core(
            &tmp_dir,
            "DOMAIN-SUFFIX,example.com,PROXY\nMATCH,DIRECT",
        )
        .expect("live save custom rules");
        assert_eq!(rules_res["ok"], true);
        assert!(
            engine.config_snapshot().dns.ipv6,
            "live custom rules save must preserve Android VPN dns.ipv6=true"
        );

        // 4. Saving redacted active YAML live must preserve dns.ipv6=true.
        let active_yaml = android_get_active_yaml_core(&tmp_dir).expect("get active yaml");
        let yaml_str = active_yaml["yaml"].as_str().expect("yaml text");
        let save_yaml_res =
            android_save_active_yaml_core(&tmp_dir, yaml_str).expect("save active yaml");
        assert_eq!(save_yaml_res["ok"], true);
        assert!(
            engine.config_snapshot().dns.ipv6,
            "live active YAML save must preserve Android VPN dns.ipv6=true"
        );

        drop(engine);
        assert!(stop_android_vpn_core());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn android_probe_exit_ip_supports_demo_sandbox_and_reject_outbound() {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();
        clear_android_exit_ip_cache();
        let tmp_dir =
            std::env::temp_dir().join(format!("rustclash-jni-exit-ip-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");
        let protector = Arc::new(CallbackSocketProtector::counting("unit-protect", false));

        // 1. Live VPN + Demo Sandbox returns deterministic verified sandbox exit IP metadata.
        let res = start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            Some(&tmp_dir),
            "",
            false,
            false,
            protector,
        )
        .expect("start_android_vpn_with_options");
        assert_eq!(res["ok"], true);
        let demo_on = android_set_demo_sandbox_core(true).expect("enable demo sandbox");
        assert_eq!(demo_on["ok"], true);

        let demo_ip = android_probe_exit_ip_core(&tmp_dir, false).expect("probe demo exit ip");
        assert_eq!(demo_ip["ok"], true);
        assert_eq!(demo_ip["verified"], true);
        assert_eq!(demo_ip["demoMode"], true);
        assert_eq!(demo_ip["ip"], "198.51.100.42");
        assert_eq!(demo_ip["countryCode"], "SG");
        assert_eq!(demo_ip["asn"], "AS64512");
        assert_eq!(demo_ip["vpnRunning"], true);

        assert!(stop_android_vpn_core());

        // 2. Offline profile with primary group selecting REJECT reports verified=false & Blocked.
        let reject_yaml = r#"
proxies:
  - name: "Node-A"
    type: ss
    server: 198.51.100.9
    port: 8388
    cipher: aes-128-gcm
    password: "secret"
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["REJECT", "Node-A"]
rules:
  - "MATCH,PROXY"
"#;
        let _ = android_import_unified_core(&tmp_dir, reject_yaml, true, true)
            .expect("import reject yaml");
        let _ = android_select_proxy_persisted_core(&tmp_dir, "PROXY", "REJECT")
            .expect("select REJECT");

        let blocked_ip = android_probe_exit_ip_core(&tmp_dir, true).expect("probe blocked exit ip");
        assert_eq!(blocked_ip["ok"], true);
        assert_eq!(blocked_ip["verified"], false);
        assert_eq!(blocked_ip["ipType"], "Blocked");
        assert_eq!(blocked_ip["outbound"], "REJECT");
        assert_eq!(blocked_ip["vpnRunning"], false);

        clear_android_exit_ip_cache();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn live_import_with_auto_select_false_keeps_connected_node_and_profile() {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();
        let tmp_dir = std::env::temp_dir().join(format!(
            "rustclash-jni-import-keep-active-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");
        let protector = Arc::new(CallbackSocketProtector::counting("unit-protect", false));

        let res = start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            Some(&tmp_dir),
            "",
            false,
            false,
            protector,
        )
        .expect("start_android_vpn_with_options");
        assert_eq!(res["ok"], true);

        // 1. First import into empty starter auto-selects Node-Active even with auto_select=false.
        let first = android_import_unified_core(
            &tmp_dir,
            "ss://YWVzLTEyOC1nY206cGFzczE=@198.51.100.30:8388#Node-Active",
            true,
            false,
        )
        .expect("first import");
        assert_eq!(first["effectiveOutbound"], "Node-Active");
        let initial_profile_id = first["activeProfileId"].as_str().unwrap().to_string();

        // 2. Importing another URI with auto_select=false keeps Node-Active selected live.
        let second = android_import_unified_core(
            &tmp_dir,
            "ss://YWVzLTEyOC1nY206cGFzczI=@198.51.100.31:8388#Node-Extra",
            true,
            false,
        )
        .expect("second import");
        assert_eq!(second["effectiveOutbound"], "Node-Active");
        assert_eq!(second["count"], 1);
        assert_eq!(second["totalNodes"], 2);

        // 3. Importing a Clash YAML with auto_select=false does NOT bump live router epoch or switch away.
        let (_, engine) = live_runtime_and_engine().expect("live engine");
        let epoch_before = engine.router().epoch();
        let yaml = r#"
proxies:
  - name: "YAML-NewNode"
    type: ss
    server: 198.51.100.32
    port: 8388
    cipher: aes-128-gcm
    password: "pass"
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["YAML-NewNode", "DIRECT"]
rules:
  - "MATCH,PROXY"
"#;
        let third =
            android_import_unified_core(&tmp_dir, yaml, true, false).expect("third yaml import");
        assert_eq!(third["effectiveOutbound"], "Node-Active");
        assert_eq!(third["activeProfileId"], initial_profile_id);
        assert_ne!(third["importedProfileId"], initial_profile_id);
        assert_eq!(
            engine.router().epoch(),
            epoch_before,
            "inactive YAML import must not reload the live router or disrupt active connections"
        );

        drop(engine);
        assert!(stop_android_vpn_core());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn android_get_diagnostics_preserves_failures_under_heavy_normal_traffic_churn() {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();
        let tmp_dir = std::env::temp_dir().join(format!(
            "rustclash-jni-failed-diag-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");
        let protector = Arc::new(CallbackSocketProtector::counting("unit-protect", false));

        let res = start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            Some(&tmp_dir),
            "",
            false,
            false,
            protector,
        )
        .expect("start_android_vpn_with_options");
        assert_eq!(res["ok"], true);

        let (_, engine) = live_runtime_and_engine().expect("live engine");
        let hub = engine.hub();

        // Record an early failed connection
        let failed_target =
            proxy_core::addr::TargetAddr::new_domain("broken.example.test", 443).unwrap();
        let failed_guard = hub.register_connection_guard(
            "TUN(smoltcp)",
            "tcp",
            None,
            &failed_target,
            None,
            "MATCH",
            "",
            vec!["PROXY".to_string()],
        );
        failed_guard.record_failed("upstream TLS handshake timed out");

        // Churn 260 normal closed connections so `recent_diagnostics` (cap 200) evicts the failure
        for i in 0..260 {
            let t = proxy_core::addr::TargetAddr::new_domain(format!("ok-{i}.example.test"), 443)
                .unwrap();
            let g = hub.register_connection_guard(
                "TUN(smoltcp)",
                "tcp",
                None,
                &t,
                None,
                "MATCH",
                "",
                vec!["DIRECT".to_string()],
            );
            g.mark_established();
            drop(g);
        }

        let snap = android_get_diagnostics_core(50);
        assert_eq!(snap["ok"], true);
        assert_eq!(snap["vpnRunning"], true);
        let items = snap["diagnostics"].as_array().expect("diagnostics array");
        assert!(
            items.iter().any(|item| {
                item["metadata"]["host"] == "broken.example.test"
                    && item["status"] == "failed"
                    && item["error"]
                        .as_str()
                        .is_some_and(|e| e.contains("handshake timed out"))
            }),
            "android_get_diagnostics_core must preserve evicted failures from failed_diagnostics ring"
        );

        drop(engine);
        assert!(stop_android_vpn_core());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn android_vpn_start_and_reload_enforce_tun_dns_hijack_true() {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();
        let tmp_dir =
            std::env::temp_dir().join(format!("rustclash-jni-dns-hijack-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");
        let protector = Arc::new(CallbackSocketProtector::counting("unit-dns-hijack", false));

        let cases = [
            (
                "dns-hijack: false",
                "mixed-port: 0\nexternal-controller: \"\"\nmode: rule\ntun:\n  dns-hijack: false\nrules:\n  - MATCH,DIRECT\n",
            ),
            (
                "dns-hijack: []",
                "mixed-port: 0\nexternal-controller: \"\"\nmode: rule\ntun:\n  dns-hijack: []\nrules:\n  - MATCH,DIRECT\n",
            ),
        ];

        for (label, raw_yaml) in cases {
            let parsed = ClashConfig::from_yaml_str(raw_yaml).expect("parse raw yaml");
            assert!(
                !parsed.tun.dns_hijack,
                "precondition: raw YAML ({label}) must deserialize tun.dns_hijack=false"
            );

            // 1. Inline YAML start (`state_dir = None`)
            let inline_res = start_android_vpn_with_options(
                #[cfg(unix)]
                None,
                None,
                raw_yaml,
                false,
                true,
                Arc::clone(&protector),
            )
            .expect("inline YAML start");
            assert_eq!(inline_res["ok"], true);
            {
                let (_, engine) = live_runtime_and_engine().expect("live inline engine");
                assert!(
                    engine.config_snapshot().tun.dns_hijack,
                    "inline YAML start must force cfg.tun.dns_hijack=true ({label})"
                );
                assert!(
                    engine.router().tun_dns_hijack(),
                    "inline YAML start must force router.tun_dns_hijack()=true ({label})"
                );
            }

            // 2. Live reload (`android_reload_config_core` / `nativeReloadConfig`)
            let reload_res = android_reload_config_core(raw_yaml).expect("live reload");
            assert_eq!(reload_res["ok"], true);
            {
                let (_, engine) = live_runtime_and_engine().expect("live reloaded engine");
                assert!(
                    engine.config_snapshot().tun.dns_hijack,
                    "live reload must force cfg.tun.dns_hijack=true ({label})"
                );
                assert!(
                    engine.router().tun_dns_hijack(),
                    "live reload must force router.tun_dns_hijack()=true ({label})"
                );
            }
            assert!(stop_android_vpn_core());

            // 3. `state_dir` profile start with persisted YAML containing `dns-hijack: false` / `[]`
            let case_dir = tmp_dir.join(if label.contains("false") {
                "case-false"
            } else {
                "case-empty"
            });
            std::fs::create_dir_all(&case_dir).expect("create case dir");
            {
                let mgr = ProfileManager::open_or_init(&case_dir).expect("init profile manager");
                mgr.persist_active_yaml(&parsed, Some(raw_yaml), None)
                    .expect("persist dns-hijack-disabled active yaml");
                let (disk_cfg, _) = mgr.load_active_config().expect("reload persisted yaml");
                assert!(
                    !disk_cfg.tun.dns_hijack,
                    "persisted profile YAML ({label}) should still have dns_hijack=false on disk"
                );
            }
            let state_res = start_android_vpn_with_options(
                #[cfg(unix)]
                None,
                Some(&case_dir),
                "",
                false,
                true,
                Arc::clone(&protector),
            )
            .expect("state_dir profile start");
            assert_eq!(state_res["ok"], true);
            {
                let (_, engine) = live_runtime_and_engine().expect("live state_dir engine");
                assert!(
                    engine.config_snapshot().tun.dns_hijack,
                    "state_dir start must force cfg.tun.dns_hijack=true ({label})"
                );
                assert!(
                    engine.router().tun_dns_hijack(),
                    "state_dir start must force router.tun_dns_hijack()=true ({label})"
                );
            }
            assert!(stop_android_vpn_core());
        }

        // 4. Demo mode start also enforces `tun.dns_hijack = true`
        let demo_res = start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            Some(&tmp_dir),
            "",
            true,
            true,
            protector,
        )
        .expect("demo mode start");
        assert_eq!(demo_res["ok"], true);
        {
            let (_, engine) = live_runtime_and_engine().expect("live demo engine");
            assert!(
                engine.config_snapshot().tun.dns_hijack,
                "demo start must force cfg.tun.dns_hijack=true"
            );
            assert!(
                engine.router().tun_dns_hijack(),
                "demo start must force router.tun_dns_hijack()=true"
            );
        }
        assert!(stop_android_vpn_core());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn stop_android_vpn_core_does_not_panic_inflight_block_on_timer() {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();
        let protector = Arc::new(CallbackSocketProtector::counting("unit-rt-race", false));

        let res = start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            None,
            "",
            false,
            false,
            protector,
        )
        .expect("start_android_vpn_with_options");
        assert_eq!(res["ok"], true);

        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let worker = std::thread::spawn(move || -> (usize, Duration) {
            let (runtime, _engine) =
                live_runtime_and_engine().expect("worker acquired live runtime");
            let started = Instant::now();
            let val = runtime.block_on(async move {
                entered_tx.send(()).expect("signal block_on entry");
                tokio::time::sleep(Duration::from_millis(250)).await;
                42usize
            });
            (val, started.elapsed())
        });

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker entered runtime.block_on");
        std::thread::sleep(Duration::from_millis(30));

        assert!(
            stop_android_vpn_core(),
            "stop_android_vpn_core must succeed while JNI block_on is in flight"
        );
        assert!(
            live_runtime_and_engine().is_none(),
            "global ANDROID_RUNTIME must be cleared immediately on stop"
        );

        let (val, elapsed) = worker
            .join()
            .expect("in-flight runtime.block_on thread must complete cleanly with zero panic");
        assert_eq!(val, 42);
        assert!(
            elapsed >= Duration::from_millis(200),
            "sleep future should finish cleanly without premature timer driver shutdown (elapsed={elapsed:?})"
        );
    }

    #[test]
    fn android_diagnose_site_demo_separates_http_and_udp_ssrf_allowlists() {
        struct DemoVpnCleanupGuard {
            state_dir: PathBuf,
            stopped: bool,
        }

        impl Drop for DemoVpnCleanupGuard {
            fn drop(&mut self) {
                if !self.stopped {
                    let _ = stop_android_vpn_core();
                }
                let _ = std::fs::remove_dir_all(&self.state_dir);
            }
        }

        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();
        let state_dir = std::env::temp_dir().join(format!(
            "rustclash-jni-demo-site-ssrf-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&state_dir).expect("create temp state dir");
        let mut cleanup = DemoVpnCleanupGuard {
            state_dir: state_dir.clone(),
            stopped: false,
        };

        let protector = Arc::new(CallbackSocketProtector::counting(
            "unit-demo-site-ssrf",
            false,
        ));
        let started = start_android_vpn_with_state_dir(
            #[cfg(unix)]
            None,
            Some(&state_dir),
            "",
            true,
            protector,
        )
        .expect("start live Android Demo VPN");
        assert_eq!(started["ok"], true);

        let dns_listen = started["dnsListen"]
            .as_str()
            .expect("demo VPN must report dnsListen")
            .to_string();
        let dns_addr: std::net::SocketAddr = dns_listen
            .parse()
            .expect("dnsListen must be a valid SocketAddr");
        let dns_port = dns_addr.port();

        let http_benchmark_origin = {
            let (_, engine) = live_runtime_and_engine().expect("live demo engine");
            let demo = engine.demo_info();
            assert!(demo.enabled, "demo sandbox must be active");
            assert!(
                !demo.http_benchmark_origin.is_empty(),
                "demo http_benchmark_origin must be populated"
            );
            demo.http_benchmark_origin
        };

        // HTTP site probes targeting the local Demo DNS listener MUST be blocked by SSRF
        // across IPv4 literal, localhost hostname, and IPv4-mapped IPv6 encodings.
        for blocked_target in [
            format!("http://{dns_listen}/"),
            format!("http://localhost:{dns_port}/"),
            format!("http://[::ffff:127.0.0.1]:{dns_port}/"),
        ] {
            let err = android_diagnose_site_core(&state_dir, &blocked_target).expect_err(&format!(
                "HTTP site diagnose targeting Demo dns_listen ({blocked_target}) must be rejected"
            ));
            assert!(
                err.contains("blocked by SSRF protection"),
                "expected SSRF rejection for {blocked_target}, got: {err}"
            );
        }

        // Positive control: diagnosing the Demo HTTP benchmark origin must succeed AND still
        // verify UDP DNS against the Demo DNS listener via the separated UDP allowlist.
        let ok_target = format!("{http_benchmark_origin}/generate_204");
        let diag = android_diagnose_site_core(&state_dir, &ok_target)
            .expect("Demo HTTP benchmark origin diagnosis must succeed");
        assert_eq!(diag["ok"], true);
        assert_eq!(diag["vpnRunning"], true);
        assert_eq!(
            diag["diagnosis"]["waterfall"]["verdict"], "reachable",
            "Demo benchmark origin must be reachable: {diag}"
        );
        assert_eq!(
            diag["diagnosis"]["waterfall"]["http_status"], 204,
            "Demo benchmark origin must return HTTP 204: {diag}"
        );
        assert_eq!(
            diag["diagnosis"]["waterfall"]["udp_probe"]["status"], "verified",
            "Demo UDP DNS probe must remain verified via separated UDP allowlist: {diag}"
        );

        assert!(stop_android_vpn_core());
        cleanup.stopped = true;
    }

    #[test]
    fn window_diagnostic_sections_prioritizes_non_port_7_failures_ahead_of_reachability_probe_burst()
     {
        let since_ms = 10_000;
        let until_ms = 20_000;
        let mut conns = Vec::new();

        // 85 TCP :7 `InetAddress.isReachable()` probes interleaved with 3 real failures.
        for i in 0..85usize {
            let mut probe = sample_conn(
                &format!("probe-{i}"),
                "tcp",
                &format!("120.240.130.{}", 10 + i),
                "DIRECT",
                15_000 - i as u64,
                Some(15_100 - i as u64),
                None,
                0,
                0,
                None,
                "failed",
                Some("connection refused"),
            );
            probe.metadata.destination_port = 7;
            conns.push(probe);

            if i == 10 {
                conns.push(sample_conn(
                    "real-tcp-443",
                    "tcp",
                    "api.example.com",
                    "PROXY-HK",
                    14_990,
                    Some(15_050),
                    None,
                    0,
                    0,
                    None,
                    "failed",
                    Some("tls handshake eof"),
                ));
            } else if i == 50 {
                conns.push(sample_conn(
                    "real-udp-443",
                    "udp",
                    "quic.example.com",
                    "DIRECT",
                    14_950,
                    Some(15_010),
                    None,
                    0,
                    0,
                    None,
                    "failed",
                    Some("Network is unreachable (os error 101)"),
                ));
            } else if i == 84 {
                let mut udp_port7 = sample_conn(
                    "real-udp-7",
                    "udp",
                    "echo.example.com",
                    "DIRECT",
                    14_900,
                    Some(14_910),
                    None,
                    0,
                    0,
                    None,
                    "failed",
                    Some("udp timeout"),
                );
                udp_port7.metadata.destination_port = 7;
                conns.push(udp_port7);
            }
        }

        let sec = build_window_diagnostic_sections(&conns, since_ms, until_ms, &HashMap::new());
        assert_eq!(sec.window_failed, 88);
        assert_eq!(sec.failed_connections_json.len(), 80);

        // All 3 non-TCP-port-7 failures must appear first, in their original relative order,
        // even though they occurred after >80 TCP :7 probes in the slice.
        assert_eq!(sec.failed_connections_json[0]["host"], "api.example.com");
        assert_eq!(sec.failed_connections_json[1]["host"], "quic.example.com");
        assert_eq!(sec.failed_connections_json[2]["host"], "echo.example.com");
        assert_eq!(sec.failed_connections_json[2]["network"], "udp");
        assert_eq!(sec.failed_connections_json[2]["destinationPort"], 7);

        // Remaining 77 slots are filled by the TCP :7 probes.
        for entry in &sec.failed_connections_json[3..] {
            assert_eq!(entry["network"], "tcp");
            assert_eq!(entry["destinationPort"], 7);
        }
    }

    fn spawn_test_http_sub_server(
        body_slot: Arc<Mutex<String>>,
    ) -> (
        std::net::SocketAddr,
        tokio::runtime::Runtime,
        tokio::sync::watch::Sender<bool>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build sub server tokio rt");
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let addr = rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind local sub server");
            let local_addr = listener.local_addr().expect("sub server local_addr");
            let mut stop_loop = stop_rx;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop_loop.changed() => break,
                        acc = listener.accept() => {
                            let Ok((mut sock, _)) = acc else { break };
                            let body = body_slot.lock().clone();
                            tokio::spawn(async move {
                                let mut req = [0u8; 1024];
                                let _ = sock.read(&mut req).await;
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/yaml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                            });
                        }
                    }
                }
            });
            local_addr
        });
        (addr, rt, stop_tx)
    }

    #[cfg(unix)]
    #[test]
    fn android_status_json_exposes_tun_liveness_handle_drops_protect_failures_and_passive_health() {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();

        // 0. Disconnected runtime reports tunAlive=false & zeroed health fields.
        let idle = android_status_json_core();
        assert_eq!(idle["running"], false);
        assert_eq!(idle["tunAlive"], false);
        assert!(idle["tunLastError"].is_null());
        assert_eq!(idle["lastNetworkHandle"], 0);
        assert_eq!(idle["txWriteDrops"], 0);
        assert_eq!(idle["protectFailures"], 0);

        // 1. Unit-verify DnsErrorRollingWindow rolling accumulation and 120s decay.
        let mut dns_win = DnsErrorRollingWindow::new();
        assert_eq!(dns_win.record_and_recent_total(1_000, 0), 0);
        assert_eq!(dns_win.record_and_recent_total(1_005, 3), 3);
        assert_eq!(dns_win.record_and_recent_total(1_060, 5), 5);
        assert_eq!(dns_win.record_and_recent_total(1_125, 5), 2);
        assert_eq!(dns_win.record_and_recent_total(1_200, 5), 0);

        // 2. Start live VPN with real socketpair TUN fd and a protector that can fail on demand.
        let tmp_dir = std::env::temp_dir().join(format!(
            "rustclash-jni-status-health-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");
        let mut fds = [-1i32; 2];
        let mut rc =
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, fds.as_mut_ptr()) };
        if rc != 0 {
            rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
        }
        assert_eq!(rc, 0, "socketpair must succeed");
        let tun_owned = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let peer_fd = fds[1];

        let fail_protect = Arc::new(AtomicBool::new(false));
        let fail_flag_cb = Arc::clone(&fail_protect);
        let protector = Arc::new(CallbackSocketProtector::new_unix(
            "unit-status-health-protect",
            true,
            move |_fd| {
                if fail_flag_cb.load(Ordering::Acquire) {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "simulated protect failure",
                    ))
                } else {
                    Ok(())
                }
            },
        ));

        let started = start_android_vpn_with_options(
            Some(tun_owned),
            Some(&tmp_dir),
            "",
            false,
            true,
            protector,
        )
        .expect("start_android_vpn_with_options");
        assert_eq!(started["ok"], true);

        // Record network handle, a protect failure, passive direct/proxy attempts & failures, and DNS query.
        let _ = notify_android_network_changed_with_caps_core(9163, true, true);
        fail_protect.store(true, Ordering::Release);
        let bind_err = proxy_core::platform::socket_protect::protected_udp_bind(
            std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            None,
        );
        assert!(
            bind_err.is_err(),
            "simulated protect failure must fail bind"
        );
        fail_protect.store(false, Ordering::Release);

        {
            let (runtime, engine) = live_runtime_and_engine().expect("live engine");
            let hub = engine.hub();
            let direct_target =
                proxy_core::addr::TargetAddr::new_domain("direct.example.test", 443).unwrap();
            let dg_ok = hub.register_connection_guard(
                "TUN(smoltcp)",
                "tcp",
                None,
                &direct_target,
                None,
                "MATCH",
                "",
                vec!["DIRECT".to_string()],
            );
            dg_ok.mark_established();
            drop(dg_ok);

            let dg_fail = hub.register_connection_guard(
                "TUN(smoltcp)",
                "tcp",
                None,
                &direct_target,
                None,
                "MATCH",
                "",
                vec!["DIRECT".to_string()],
            );
            dg_fail.record_failed("connection refused");

            let proxy_target =
                proxy_core::addr::TargetAddr::new_domain("proxy.example.test", 443).unwrap();
            let pg_ok = hub.register_connection_guard(
                "TUN(smoltcp)",
                "tcp",
                None,
                &proxy_target,
                None,
                "MATCH",
                "",
                vec!["Node-HK".to_string(), "PROXY".to_string()],
            );
            pg_ok.mark_established();
            drop(pg_ok);

            for _ in 0..3 {
                let pg_fail = hub.register_connection_guard(
                    "TUN(smoltcp)",
                    "tcp",
                    None,
                    &proxy_target,
                    None,
                    "MATCH",
                    "",
                    vec!["Node-HK".to_string(), "PROXY".to_string()],
                );
                pg_fail.record_failed("upstream handshake timeout");
            }

            let dns_q = proxy_core::dns::wire::build_dns_query(
                0x2233,
                "status-check.example.test",
                proxy_core::dns::wire::QTYPE_A,
            );
            let _ = runtime.block_on(engine.router().dns().handle_dns_packet(&dns_q));
        }

        let live = android_status_json_core();
        assert_eq!(live["running"], true);
        assert_eq!(live["tunAlive"], true);
        assert!(live["tunLastError"].is_null());
        assert!(
            live.get("lastRxError").is_none(),
            "healthy status must omit lastRxError so Android optString never sees literal 'null'"
        );
        assert_eq!(live["lastNetworkHandle"], 9163);
        assert_eq!(live["txWriteDrops"], 0);
        assert!(
            live["protectFailures"].as_u64().unwrap_or(0) >= 1,
            "protectFailures must report simulated failure: {live}"
        );

        let ph = &live["passiveHealth"];
        assert_eq!(ph["windowSecs"], 120);
        assert!(ph["directAttempts"].as_u64().unwrap_or(0) >= 2);
        assert!(ph["directFailures"].as_u64().unwrap_or(0) >= 1);
        assert!(ph["consecutiveDirectFailures"].as_u64().unwrap_or(0) >= 1);
        assert!(ph["lastDirectSuccessUnixMs"].as_u64().is_some());
        assert!(ph["proxyAttempts"].as_u64().unwrap_or(0) >= 4);
        assert!(ph["proxyFailures"].as_u64().unwrap_or(0) >= 3);
        assert!(ph["consecutiveProxyFailures"].as_u64().unwrap_or(0) >= 3);
        assert!(ph["lastProxySuccessUnixMs"].as_u64().is_some());
        assert!(ph["dnsQueries"].as_u64().unwrap_or(0) >= 1);
        assert!(ph["dnsErrors"].as_u64().is_some());
        assert!(ph["recentDnsFailures"].as_u64().is_some());

        // 3. Close peer end of TUN socketpair so rx_thread exits on EOF -> tunAlive flips to false!
        unsafe {
            libc::close(peer_fd);
        }
        let mut saw_dead = None;
        for _ in 0..40 {
            let st = android_status_json_core();
            if st["tunAlive"] == false {
                saw_dead = Some(st);
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let dead = saw_dead.expect("closing peer TUN fd must flip tunAlive to false");
        let err_str = dead["tunLastError"]
            .as_str()
            .expect("tunLastError must contain descriptive reason");
        assert!(
            err_str.contains("EOF") || err_str.contains("POLLHUP") || err_str.contains("TUN rx"),
            "unexpected tunLastError: {err_str}"
        );
        assert_eq!(dead["lastRxError"], dead["tunLastError"]);

        assert!(stop_android_vpn_core());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn transactional_refresh_and_save_yaml_leave_disk_and_index_untouched_when_live_activation_fails()
     {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();

        let tmp_dir =
            std::env::temp_dir().join(format!("rustclash-jni-tx-atomic-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");

        let sub_yaml_v1 = r#"
mixed-port: 0
allow-lan: true
bind-address: "*"
external-controller: 0.0.0.0:9090
mode: rule
dns:
  enable: true
  listen: 0.0.0.0:5353
proxies:
  - name: "SubNode-V1"
    type: socks5
    server: 127.0.0.1
    port: 11081
proxy-groups:
  - name: "PROXY"
    type: select
    proxies:
      - "SubNode-V1"
      - "DIRECT"
rules:
  - "DOMAIN-SUFFIX,v1.example,PROXY"
  - "MATCH,DIRECT"
"#;
        let sub_yaml_v2 = r#"
mixed-port: 0
allow-lan: false
mode: rule
dns:
  enable: true
  listen: 127.0.0.1:0
proxies:
  - name: "SubNode-V2"
    type: socks5
    server: 127.0.0.1
    port: 11082
  - name: "SubNode-V3"
    type: socks5
    server: 127.0.0.1
    port: 11083
proxy-groups:
  - name: "PROXY"
    type: select
    proxies:
      - "SubNode-V2"
      - "SubNode-V3"
      - "DIRECT"
rules:
  - "DOMAIN-SUFFIX,v2.example,PROXY"
  - "MATCH,DIRECT"
"#;

        let body_slot = Arc::new(Mutex::new(sub_yaml_v1.to_string()));
        let (sub_addr, sub_rt, sub_stop) = spawn_test_http_sub_server(Arc::clone(&body_slot));
        let sub_url = format!("http://{sub_addr}/sub.yaml");

        // 1. Import subscription v1 offline and verify pre-commit Android local-only sanitization.
        let imp = android_import_unified_core(&tmp_dir, &sub_url, true, true)
            .expect("import v1 subscription");
        assert_eq!(imp["ok"], true);
        let sub_id = imp["importedProfileId"]
            .as_str()
            .expect("importedProfileId")
            .to_string();

        let yaml_path = tmp_dir.join("profiles").join(format!("{sub_id}.yaml"));
        let index_path = tmp_dir.join("profiles").join("profiles_index.json");
        let disk_yaml_v1 = std::fs::read_to_string(&yaml_path).expect("read v1 disk yaml");
        let parsed_v1 = ClashConfig::from_yaml_str(&disk_yaml_v1).expect("parse v1 disk yaml");
        assert!(
            !needs_local_only_sanitization(&parsed_v1),
            "imported subscription disk YAML must be sanitized to local-only before commit: {disk_yaml_v1}"
        );

        // Also import a second inactive local YAML profile so we can test activate rollback too.
        let second_yaml = r#"
mixed-port: 0
mode: rule
proxies:
  - name: "Backup-Node"
    type: socks5
    server: 127.0.0.1
    port: 11099
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["Backup-Node", "DIRECT"]
rules:
  - "MATCH,PROXY"
"#;
        let second_imp = android_import_unified_core(&tmp_dir, second_yaml, true, false)
            .expect("import inactive second profile");
        let second_id = second_imp["importedProfileId"]
            .as_str()
            .expect("second profile id")
            .to_string();
        assert_ne!(second_id, sub_id);

        // 2. Start live VPN on active subscription v1.
        let protector = Arc::new(CallbackSocketProtector::counting("unit-tx-atomic", false));
        let started = start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            Some(&tmp_dir),
            "",
            false,
            false,
            protector,
        )
        .expect("start live VPN");
        assert_eq!(started["ok"], true);

        let yaml_bytes_before = std::fs::read(&yaml_path).expect("read yaml bytes before");
        let index_bytes_before = std::fs::read(&index_path).expect("read index bytes before");

        // 3a. Invalid YAML save fails in Phase 1 with ZERO disk writes.
        let bad_save =
            android_save_active_yaml_core(&tmp_dir, "proxies: [not-valid\nrules:\n  - BAD");
        assert!(bad_save.is_err());
        assert_eq!(std::fs::read(&yaml_path).unwrap(), yaml_bytes_before);
        assert_eq!(std::fs::read(&index_path).unwrap(), index_bytes_before);

        // 3b. Force Phase 2 live engine activation failure by shutting down the live ProxyEngine
        //     while keeping ANDROID_RUNTIME installed; Phase 1 prepare passes for valid payloads,
        //     then Phase 2 fails deterministically -> disk YAML & profiles_index.json stay untouched!
        {
            let (_, engine) = live_runtime_and_engine().expect("live engine");
            engine.shutdown();
        }

        let valid_edited_yaml = sub_yaml_v2;
        let save_err = android_save_active_yaml_core(&tmp_dir, valid_edited_yaml)
            .expect_err("live save_active_yaml must fail when engine activation fails");
        assert!(
            save_err.contains("shutting down"),
            "unexpected save error: {save_err}"
        );
        assert_eq!(
            std::fs::read(&yaml_path).unwrap(),
            yaml_bytes_before,
            "failed live save_active_yaml must NOT modify disk YAML"
        );
        assert_eq!(
            std::fs::read(&index_path).unwrap(),
            index_bytes_before,
            "failed live save_active_yaml must NOT modify profiles_index.json"
        );

        let preset_err = android_set_routing_preset_core(&tmp_dir, "global")
            .expect_err("live set_routing_preset must fail when engine activation fails");
        assert!(preset_err.contains("shutting down"));
        assert_eq!(std::fs::read(&yaml_path).unwrap(), yaml_bytes_before);
        assert_eq!(std::fs::read(&index_path).unwrap(), index_bytes_before);

        let rules_err =
            android_save_custom_rules_core(&tmp_dir, "DOMAIN-SUFFIX,x.test,DIRECT\nMATCH,DIRECT")
                .expect_err("live save_custom_rules must fail when engine activation fails");
        assert!(rules_err.contains("shutting down"));
        assert_eq!(std::fs::read(&yaml_path).unwrap(), yaml_bytes_before);
        assert_eq!(std::fs::read(&index_path).unwrap(), index_bytes_before);

        let act_err = android_activate_profile_core(&tmp_dir, &second_id)
            .expect_err("live activate_profile must fail when engine activation fails");
        assert!(act_err.contains("shutting down"));
        assert_eq!(std::fs::read(&index_path).unwrap(), index_bytes_before);

        // 3c. Point subscription server to valid v2 YAML, refresh -> Phase 2 fails!
        //     Disk YAML MUST remain v1 byte-for-byte, proxy_count stays 1, AND last_error is recorded!
        *body_slot.lock() = sub_yaml_v2.to_string();
        let refresh_err = android_refresh_profile_core(&tmp_dir, &sub_id)
            .expect_err("live refresh must fail when engine activation fails");
        assert!(
            refresh_err.contains("shutting down"),
            "unexpected refresh error: {refresh_err}"
        );
        assert_eq!(
            std::fs::read(&yaml_path).unwrap(),
            yaml_bytes_before,
            "failed live refresh must leave v1 disk YAML byte-for-byte untouched"
        );

        let snap_after = android_profiles_snapshot_core(&tmp_dir).expect("profiles snapshot");
        let prof_after = snap_after["profilesSnapshot"]["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == sub_id)
            .expect("subscription profile present");
        assert_eq!(
            prof_after["proxy_count"], 1,
            "failed refresh must not overwrite proxy_count on disk index"
        );
        assert!(
            prof_after["last_error"]
                .as_str()
                .is_some_and(|e| e.contains("shutting down")),
            "failed refresh must preserve descriptive last_error: {prof_after}"
        );

        assert!(stop_android_vpn_core());
        let _ = sub_stop.send(true);
        sub_rt.shutdown_timeout(Duration::from_millis(200));
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn strict_compat_rejects_incompatible_yaml_emptied_groups_mrs_providers_and_relay_downgrades() {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();

        let tmp_dir = std::env::temp_dir().join(format!(
            "rustclash-jni-strict-compat-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");

        // Seed a clean baseline profile first.
        let clean_yaml = r#"
mixed-port: 0
mode: rule
proxies:
  - name: "Clean-Node"
    type: socks5
    server: 127.0.0.1
    port: 11080
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["Clean-Node", "DIRECT"]
rules:
  - "DOMAIN-SUFFIX,clean.example,PROXY"
  - "MATCH,DIRECT"
"#;
        let base_imp =
            android_import_unified_with_strict_core(&tmp_dir, clean_yaml, true, true, true)
                .expect("clean YAML must pass strictCompat=true");
        assert_eq!(base_imp["ok"], true);
        let active_id = base_imp["activeProfileId"].as_str().unwrap().to_string();
        let active_yaml_path = tmp_dir.join("profiles").join(format!("{active_id}.yaml"));
        let baseline_bytes = std::fs::read(&active_yaml_path).expect("read baseline yaml");

        let strict_cases = [
            (
                "unsupported proxy",
                r#"
proxies:
  - name: "Good"
    type: socks5
    server: 127.0.0.1
    port: 11080
  - name: "Bad-Snell"
    type: snell
    server: 127.0.0.1
    port: 11081
    psk: "secret"
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["Good"]
rules:
  - "MATCH,PROXY"
"#,
            ),
            (
                "emptied group",
                r#"
proxies:
  - name: "HK-01"
    type: socks5
    server: 127.0.0.1
    port: 11080
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["HK-01", "US-Empty"]
  - name: "US-Empty"
    type: select
    include-all: true
    filter: "^US-"
rules:
  - "MATCH,PROXY"
"#,
            ),
            (
                "pruned mrs rule-provider",
                r#"
proxies:
  - name: "HK-01"
    type: socks5
    server: 127.0.0.1
    port: 11080
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["HK-01"]
rule-providers:
  ads-mrs:
    type: http
    behavior: domain
    format: mrs
    url: "https://example.com/ads.mrs"
rules:
  - "RULE-SET,ads-mrs,REJECT"
  - "MATCH,PROXY"
"#,
            ),
            (
                "downgraded relay group",
                r#"
proxies:
  - name: "Hop-1"
    type: socks5
    server: 127.0.0.1
    port: 11080
  - name: "Hop-2"
    type: socks5
    server: 127.0.0.1
    port: 11081
proxy-groups:
  - name: "Chain"
    type: relay
    proxies: ["Hop-1", "Hop-2"]
rules:
  - "MATCH,Chain"
"#,
            ),
        ];

        for (label, yaml) in strict_cases {
            let err = android_import_unified_with_strict_core(&tmp_dir, yaml, true, true, true)
                .expect_err(&format!("strictCompat=true must reject {label}"));
            assert!(
                err.to_ascii_lowercase().contains("strict"),
                "expected strict compatibility error for {label}, got: {err}"
            );
            assert_eq!(
                std::fs::read(&active_yaml_path).unwrap(),
                baseline_bytes,
                "rejected strict import ({label}) must leave disk YAML untouched"
            );
        }

        // Now verify strictCompat=true on HTTPS subscription refresh leaves v1 disk untouched and records last_error.
        let body_slot = Arc::new(Mutex::new(clean_yaml.to_string()));
        let (sub_addr, sub_rt, sub_stop) = spawn_test_http_sub_server(Arc::clone(&body_slot));
        let sub_url = format!("http://{sub_addr}/strict-sub.yaml");
        let sub_imp = android_import_unified_with_strict_core(&tmp_dir, &sub_url, true, true, true)
            .expect("clean subscription import with strictCompat=true");
        let sub_id = sub_imp["importedProfileId"].as_str().unwrap().to_string();
        let sub_yaml_path = tmp_dir.join("profiles").join(format!("{sub_id}.yaml"));
        let sub_v1_bytes = std::fs::read(&sub_yaml_path).expect("read sub v1 yaml");

        let incompat_sub_yaml = r#"
proxies:
  - name: "Valid-HK"
    type: socks5
    server: 127.0.0.1
    port: 11080
  - name: "Unsupported-Snell"
    type: snell
    server: 127.0.0.1
    port: 11081
    psk: "secret"
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["Valid-HK", "Chain-Relay", "US-Only"]
  - name: "Chain-Relay"
    type: relay
    proxies: ["Valid-HK"]
  - name: "US-Only"
    type: select
    proxies: ["Unsupported-Snell"]
rule-providers:
  mrs-block:
    type: http
    behavior: domain
    format: mrs
    url: "https://example.com/block.mrs"
rules:
  - "RULE-SET,mrs-block,REJECT"
  - "DOMAIN-SUFFIX,snell-only.example,Unsupported-Snell"
  - "UNSUPPORTED-RULE-KIND,foo,PROXY"
  - "MATCH,PROXY"
"#;
        *body_slot.lock() = incompat_sub_yaml.to_string();

        let ref_err = android_refresh_profile_with_strict_core(&tmp_dir, &sub_id, true)
            .expect_err("strictCompat=true refresh must reject incompatible subscription");
        assert!(
            ref_err.to_ascii_lowercase().contains("strict"),
            "unexpected strict refresh error: {ref_err}"
        );
        assert_eq!(
            std::fs::read(&sub_yaml_path).unwrap(),
            sub_v1_bytes,
            "strict refresh failure must leave disk YAML untouched"
        );
        let snap_err = android_profiles_snapshot_core(&tmp_dir).expect("snapshot after strict err");
        let prof_err = snap_err["profilesSnapshot"]["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == sub_id)
            .expect("sub profile present");
        assert!(
            prof_err["last_error"]
                .as_str()
                .is_some_and(|e| e.to_ascii_lowercase().contains("strict")),
            "strict refresh failure must persist last_error: {prof_err}"
        );

        // Same payload with strictCompat=false succeeds, clears last_error, emits full compatibilityReport & counters!
        let ref_ok = android_refresh_profile_with_strict_core(&tmp_dir, &sub_id, false)
            .expect("lenient refresh with strictCompat=false must succeed");
        assert_eq!(ref_ok["ok"], true);
        assert_eq!(ref_ok["skippedUnsupported"].as_array().unwrap().len(), 1);
        let compat = &ref_ok["compatibilityReport"];
        assert_eq!(compat["skippedProxies"].as_array().unwrap().len(), 1);
        assert_eq!(compat["prunedRuleProviders"].as_array().unwrap().len(), 1);
        assert_eq!(compat["emptiedGroups"].as_array().unwrap().len(), 1);
        assert_eq!(compat["emptiedGroups"][0]["fallback"], "REJECT");
        assert_eq!(compat["rewrittenRules"].as_array().unwrap().len(), 1);
        assert_eq!(compat["rewrittenRules"][0]["rewrittenTarget"], "REJECT");
        assert_eq!(compat["downgradedGroups"].as_array().unwrap().len(), 1);
        assert_eq!(compat["downgradedGroups"][0]["originalType"], "relay");
        assert_eq!(compat["downgradedGroups"][0]["mappedType"], "select");
        assert!(compat["filteredRuleCount"].as_u64().unwrap_or(0) >= 1);
        assert!(
            compat["warningSummary"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
        assert_eq!(compat["hasIssues"], true);
        assert!(ref_ok["ruleSanitization"].is_object());

        let refreshed_prof = &ref_ok["refreshedProfile"];
        assert!(refreshed_prof["last_error"].is_null());
        assert_eq!(refreshed_prof["lastSkippedCount"], 1);
        assert!(
            refreshed_prof["lastFilteredRuleCount"]
                .as_u64()
                .unwrap_or(0)
                >= 1
        );
        assert_eq!(refreshed_prof["lastEmptiedGroupCount"], 1);
        assert_eq!(refreshed_prof["lastPrunedProviderCount"], 1);
        assert_eq!(refreshed_prof["lastRewrittenRuleCount"], 1);
        assert_eq!(refreshed_prof["lastDowngradedGroupCount"], 1);

        let _ = sub_stop.send(true);
        sub_rt.shutdown_timeout(Duration::from_millis(200));
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn import_refresh_and_list_profiles_emit_full_compatibility_report_counters_and_local_only_sanitization()
     {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();

        let tmp_dir = std::env::temp_dir().join(format!(
            "rustclash-jni-compat-report-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");

        let rich_incompat_yaml = r#"
allow-lan: true
bind-address: "*"
external-controller: 0.0.0.0:9090
mode: rule
dns:
  enable: true
  listen: 0.0.0.0:5353
proxies:
  - name: "Good-SS"
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-128-gcm
    password: "secret-password"
  - name: "Bad-Snell"
    type: snell
    server: 198.51.100.11
    port: 8389
    psk: "secret-psk"
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["Good-SS", "US-Only", "Relay-Chain"]
  - name: "US-Only"
    type: select
    proxies: ["Bad-Snell"]
  - name: "Relay-Chain"
    type: relay
    proxies: ["Good-SS"]
rule-providers:
  mrs-list:
    type: http
    behavior: domain
    format: mrs
    url: "https://example.com/list.mrs"
rules:
  - "RULE-SET,mrs-list,REJECT"
  - "DOMAIN-SUFFIX,snell.example,Bad-Snell"
  - "UNKNOWN-RULE-TYPE,abc,PROXY"
  - "MATCH,PROXY"
"#;

        // 1. Live VPN import emits full compatibilityReport, ruleSanitization, backward-compat skippedUnsupported,
        //    AND persists sanitized local-only YAML without exposing non-loopback listeners.
        let protector = Arc::new(CallbackSocketProtector::counting(
            "unit-compat-report",
            false,
        ));
        let started = start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            Some(&tmp_dir),
            "",
            false,
            false,
            protector,
        )
        .expect("start live VPN");
        assert_eq!(started["ok"], true);

        let imp = android_import_unified_core(&tmp_dir, rich_incompat_yaml, true, true)
            .expect("live lenient import");
        assert_eq!(imp["ok"], true);
        assert_eq!(imp["skippedUnsupported"].as_array().unwrap().len(), 1);
        assert_eq!(imp["skippedUnsupported"][0]["name"], "Bad-Snell");

        let compat = &imp["compatibilityReport"];
        assert_eq!(compat["skippedProxies"].as_array().unwrap().len(), 1);
        assert_eq!(compat["prunedRuleProviders"].as_array().unwrap().len(), 1);
        assert_eq!(compat["emptiedGroups"].as_array().unwrap().len(), 1);
        assert_eq!(compat["emptiedGroups"][0]["name"], "US-Only");
        assert_eq!(compat["emptiedGroups"][0]["fallback"], "REJECT");
        assert_eq!(compat["rewrittenRules"].as_array().unwrap().len(), 1);
        assert_eq!(compat["rewrittenRules"][0]["originalTarget"], "Bad-Snell");
        assert_eq!(compat["rewrittenRules"][0]["rewrittenTarget"], "REJECT");
        assert_eq!(compat["downgradedGroups"].as_array().unwrap().len(), 1);
        assert_eq!(compat["downgradedGroups"][0]["name"], "Relay-Chain");
        assert_eq!(compat["downgradedGroups"][0]["originalType"], "relay");
        assert_eq!(compat["downgradedGroups"][0]["mappedType"], "select");
        assert!(compat["filteredRuleCount"].as_u64().unwrap_or(0) >= 1);
        assert!(
            compat["warningSummary"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
        assert_eq!(compat["hasIssues"], true);
        assert!(imp["ruleSanitization"].is_object());
        assert!(
            imp["ruleSanitization"]["filteredRuleCount"]
                .as_u64()
                .unwrap_or(0)
                >= 1
        );

        // 2. Verify persisted disk YAML has strictly local-only listener config (including dns.listen!).
        let active_id = imp["activeProfileId"].as_str().unwrap().to_string();
        let disk_yaml =
            std::fs::read_to_string(tmp_dir.join("profiles").join(format!("{active_id}.yaml")))
                .expect("read persisted yaml");
        let disk_cfg = ClashConfig::from_yaml_str(&disk_yaml).expect("parse persisted yaml");
        assert!(!needs_local_only_sanitization(&disk_cfg));
        assert!(!disk_cfg.allow_lan);
        assert_eq!(disk_cfg.bind_address, "127.0.0.1");
        assert!(!is_non_loopback_dns_listen(&disk_cfg.dns.listen));

        // 3. Verify `android_profiles_snapshot_core` exposes all camelCase & snake_case compat counters.
        let list = android_profiles_snapshot_core(&tmp_dir).expect("profiles snapshot");
        let prof = list["profilesSnapshot"]["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == active_id)
            .expect("active profile in snapshot");
        assert_eq!(prof["lastSkippedCount"], 1);
        assert!(prof["lastFilteredRuleCount"].as_u64().unwrap_or(0) >= 1);
        assert_eq!(prof["lastEmptiedGroupCount"], 1);
        assert_eq!(prof["lastPrunedProviderCount"], 1);
        assert_eq!(prof["lastRewrittenRuleCount"], 1);
        assert_eq!(prof["lastDowngradedGroupCount"], 1);
        assert!(prof.get("matchOnlyFallbackTarget").is_some());
        // Snake_case backwards compatibility preserved too:
        assert_eq!(prof["last_skipped_count"], 1);
        assert_eq!(prof["last_emptied_group_count"], 1);
        assert_eq!(prof["last_pruned_provider_count"], 1);

        // 4. Verify MATCH-only fallback profile sets `matchOnlyFallbackTarget`.
        let match_only_yaml = r#"
mode: rule
proxies:
  - name: "Only-Node"
    type: socks5
    server: 127.0.0.1
    port: 11085
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["Only-Node"]
rules:
  - "MATCH,PROXY"
"#;
        let mo_imp = android_import_unified_core(&tmp_dir, match_only_yaml, true, true)
            .expect("import match-only yaml");
        assert_eq!(
            mo_imp["compatibilityReport"]["matchOnlyFallbackTarget"],
            "PROXY"
        );
        let mo_list =
            android_profiles_snapshot_core(&tmp_dir).expect("profiles snapshot match-only");
        let mo_prof = mo_list["profilesSnapshot"]["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == mo_imp["activeProfileId"])
            .expect("match-only profile in snapshot");
        assert_eq!(mo_prof["matchOnlyFallbackTarget"], "PROXY");

        assert!(stop_android_vpn_core());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn android_node_clone_upsert_from_clone_and_export_offline_and_live() {
        use proxy_core::{
            config::uri::parse_proxy_uri,
            outbound::vless::encryption::{config::XorMode, generate_vless_encryption_pair},
        };

        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();

        let tmp_dir = std::env::temp_dir().join(format!(
            "rust-clash-android-clone-export-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let pq = generate_vless_encryption_pair(XorMode::Native, true, true).unwrap();
        let real_uuid = "12345678-1234-4321-abcd-998877665544";
        let seed_uri = format!(
            "vless://{real_uuid}@198.51.100.10:443?type=tcp&encryption={}&security=none#po0-sh-nube-sg-lg",
            pq.encryption
        );

        // 1. Offline import + offline clone + offline clone-and-edit + offline export (sensitive & redacted).
        let imp = android_import_unified_core(&tmp_dir, &seed_uri, true, true)
            .expect("offline import VLESS PQ URI");
        assert_eq!(imp["ok"], true);
        assert_eq!(imp["effectiveProtocol"], "VLESS+Encryption");

        let cloned_off = android_clone_node_core(&tmp_dir, "po0-sh-nube-sg-lg", None, false)
            .expect("offline auto-clone");
        assert_eq!(cloned_off["ok"], true);
        assert_eq!(cloned_off["vpnRunning"], false);
        assert_eq!(cloned_off["addedNodes"][0], "po0-sh-nube-sg-lg-copy");

        let edited_clone_json = serde_json::json!({
            "type": "vless",
            "name": "hs-gz-sg-lg",
            "server": "203.0.113.88",
            "port": 24433,
            "uuid": "00000000-0000-0000-0000-000000000000",
            "encryption": REDACTED_SECRET,
            "tls": false,
            "udp": true
        })
        .to_string();
        let cf_off = android_upsert_node_from_clone_core(
            &tmp_dir,
            "po0-sh-nube-sg-lg",
            &edited_clone_json,
            true,
        )
        .expect("offline upsert from clone");
        assert_eq!(cf_off["ok"], true);
        assert_eq!(cf_off["addedNodes"][0], "hs-gz-sg-lg");
        assert_eq!(cf_off["effectiveOutbound"], "hs-gz-sg-lg");
        assert_eq!(cf_off["effectiveProtocol"], "VLESS+Encryption");

        let exp_sens_off = android_export_node_core(&tmp_dir, "hs-gz-sg-lg", true)
            .expect("offline sensitive export");
        assert_eq!(exp_sens_off["ok"], true);
        assert_eq!(exp_sens_off["name"], "hs-gz-sg-lg");
        assert_eq!(exp_sens_off["protocol"], "VLESS+Encryption");
        assert_eq!(exp_sens_off["redacted"], false);
        let uri_off = exp_sens_off["uri"].as_str().unwrap();
        let yaml_off = exp_sens_off["yaml"].as_str().unwrap();
        assert!(uri_off.contains(&format!("{real_uuid}@203.0.113.88:24433")));
        assert!(uri_off.contains(&pq.encryption));
        assert!(yaml_off.contains(&pq.encryption));
        assert_eq!(
            parse_proxy_uri(uri_off).unwrap().protocol_label(),
            "VLESS+Encryption"
        );

        let exp_red_off = android_export_node_core(&tmp_dir, "hs-gz-sg-lg", false)
            .expect("offline redacted export");
        assert_eq!(exp_red_off["ok"], true);
        assert_eq!(exp_red_off["redacted"], true);
        assert!(
            !exp_red_off["uri"]
                .as_str()
                .unwrap()
                .contains(&pq.encryption)
        );
        assert!(!exp_red_off["uri"].as_str().unwrap().contains(real_uuid));
        assert!(
            !exp_red_off["yaml"]
                .as_str()
                .unwrap()
                .contains(&pq.encryption)
        );

        // 2. Start live VPN engine and verify live clone, live upsert-from-clone, and live export.
        let protector = Arc::new(CallbackSocketProtector::counting(
            "unit-clone-export-live",
            false,
        ));
        let started = start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            Some(&tmp_dir),
            "",
            false,
            false,
            protector,
        )
        .expect("start live VPN");
        assert_eq!(started["ok"], true);

        let cloned_live =
            android_clone_node_core(&tmp_dir, "po0-sh-nube-sg-lg", Some("po0-live-copy"), false)
                .expect("live named clone");
        assert_eq!(cloned_live["ok"], true);
        assert_eq!(cloned_live["vpnRunning"], true);
        assert_eq!(cloned_live["addedNodes"][0], "po0-live-copy");

        let live_cf_json = serde_json::json!({
            "type": "vless",
            "name": "po0-live-relay",
            "server": "198.51.100.99",
            "port": 34433,
            "uuid": "00000000-0000-0000-0000-000000000000",
            "encryption": REDACTED_SECRET,
            "tls": false,
            "udp": true
        })
        .to_string();
        let cf_live =
            android_upsert_node_from_clone_core(&tmp_dir, "po0-sh-nube-sg-lg", &live_cf_json, true)
                .expect("live upsert from clone");
        assert_eq!(cf_live["ok"], true);
        assert_eq!(cf_live["vpnRunning"], true);
        assert_eq!(cf_live["effectiveOutbound"], "po0-live-relay");
        assert_eq!(cf_live["effectiveProtocol"], "VLESS+Encryption");

        let exp_sens_live = android_export_node_core(&tmp_dir, "po0-live-relay", true)
            .expect("live sensitive export");
        assert_eq!(exp_sens_live["ok"], true);
        assert_eq!(exp_sens_live["redacted"], false);
        assert_eq!(exp_sens_live["protocol"], "VLESS+Encryption");
        assert!(
            exp_sens_live["uri"]
                .as_str()
                .unwrap()
                .contains(&format!("{real_uuid}@198.51.100.99:34433"))
        );
        assert!(
            exp_sens_live["uri"]
                .as_str()
                .unwrap()
                .contains(&pq.encryption)
        );

        let exp_red_live = android_export_node_core(&tmp_dir, "po0-live-relay", false)
            .expect("live redacted export");
        assert_eq!(exp_red_live["ok"], true);
        assert_eq!(exp_red_live["redacted"], true);
        assert!(
            !exp_red_live["uri"]
                .as_str()
                .unwrap()
                .contains(&pq.encryption)
        );

        assert!(stop_android_vpn_core());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn build_window_diagnostic_sections_separates_tcp_probes_and_tcp_only_zero_rx_and_weights_coalesced()
     {
        use proxy_core::tracker::{ConnectionMetadata, ConnectionSnapshot};

        let make_conn = |id: &str,
                         network: &str,
                         port: u16,
                         outbound: &str,
                         exit_type: &str,
                         status: &str,
                         err: Option<&str>,
                         up: u64,
                         down: u64,
                         coalesced: u64| ConnectionSnapshot {
            id: id.to_string(),
            metadata: ConnectionMetadata {
                id: id.to_string(),
                network: network.to_string(),
                inbound_type: "TUN".to_string(),
                source: "198.18.0.1:40000".to_string(),
                destination_ip: None,
                destination_port: port,
                host: format!("{id}.example"),
                fake_ip: None,
                process: None,
                sniffed: false,
            },
            upload: up,
            download: down,
            start_epoch_ms: 1_000,
            chains: vec![outbound.to_string()],
            rule: "Match".to_string(),
            rule_payload: String::new(),
            effective_outbound: outbound.to_string(),
            effective_protocol: if exit_type == "DIRECT" {
                "Direct".to_string()
            } else {
                "VLESS".to_string()
            },
            exit_type: exit_type.to_string(),
            remote_endpoint: String::new(),
            status: status.to_string(),
            error: err.map(str::to_string),
            end_epoch_ms: Some(1_100),
            connect_duration_ms: if err.is_some() { None } else { Some(45) },
            coalesced_count: coalesced,
        };

        let conns = vec![
            // DIRECT: 1 coalesced TCP :7 probe burst (weight 10, all failed) + 1 normal TCP conn
            make_conn(
                "probe7",
                "tcp",
                7,
                "DIRECT",
                "DIRECT",
                "failed",
                Some("TCP connect timed out"),
                0,
                0,
                10,
            ),
            make_conn(
                "direct-ok",
                "tcp",
                443,
                "DIRECT",
                "DIRECT",
                "closed",
                None,
                100,
                500,
                1,
            ),
            // PROXY: 1 coalesced UDP zero-RX probe (weight 6) + 2 TCP zero-RX conns (weight 2)
            make_conn(
                "udp-probe",
                "udp",
                53,
                "Node-A",
                "PROXY",
                "closed",
                None,
                64,
                0,
                6,
            ),
            make_conn(
                "tcp-zero", "tcp", 443, "Node-A", "PROXY", "closed", None, 128, 0, 2,
            ),
        ];

        let sections = build_window_diagnostic_sections(&conns, 500, 2_000, &HashMap::new());
        assert_eq!(sections.window_zero_rx, 8);

        let direct_stat = sections
            .outbound_stats_json
            .iter()
            .find(|o| o["outbound"] == "DIRECT")
            .expect("DIRECT stat");
        assert_eq!(direct_stat["connections"], 11);
        assert_eq!(direct_stat["failures"], 10);
        assert_eq!(direct_stat["probeConnections"], 10);
        assert_eq!(direct_stat["probeFailures"], 10);
        assert_eq!(direct_stat["tcpConnections"], 1);
        assert_eq!(direct_stat["tcpZeroRxCount"], 0);
        assert_eq!(direct_stat["tcpDownloadBytes"], 500);

        let proxy_stat = sections
            .outbound_stats_json
            .iter()
            .find(|o| o["outbound"] == "Node-A")
            .expect("Node-A stat");
        assert_eq!(proxy_stat["connections"], 8);
        assert_eq!(proxy_stat["zeroRxCount"], 8);
        assert_eq!(proxy_stat["probeConnections"], 0);
        assert_eq!(proxy_stat["probeFailures"], 0);
        assert_eq!(proxy_stat["tcpConnections"], 2);
        assert_eq!(proxy_stat["tcpZeroRxCount"], 2);
        assert_eq!(proxy_stat["tcpDownloadBytes"], 0);
    }

    #[test]
    fn android_activate_profile_core_logs_activation_event_to_important_logs() {
        let _test_guard = UNIT_TEST_LOCK.lock();
        let _ = stop_android_vpn_core();

        let tmp_dir = std::env::temp_dir().join(format!(
            "rust-clash-android-act-log-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let yaml_a = r#"
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: "198.18.0.0/15"
proxies:
  - name: "Node-A"
    type: socks5
    server: 198.51.100.10
    port: 1080
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["Node-A"]
rules:
  - "MATCH,PROXY"
"#;
        let yaml_b = r#"
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: "198.18.0.1/16"
proxies:
  - name: "Node-B"
    type: socks5
    server: 198.51.100.20
    port: 1080
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["Node-B"]
rules:
  - "MATCH,PROXY"
"#;
        let imp_a = android_import_unified_core(&tmp_dir, yaml_a, true, true).expect("import A");
        let id_a = imp_a["importedProfileId"]
            .as_str()
            .expect("profile A id")
            .to_string();
        let imp_b = android_import_unified_core(&tmp_dir, yaml_b, true, false).expect("import B");
        let id_b = imp_b["importedProfileId"]
            .as_str()
            .expect("profile B id")
            .to_string();
        assert_ne!(id_b, id_a);

        let protector = Arc::new(CallbackSocketProtector::counting(
            "unit-activate-log",
            false,
        ));
        start_android_vpn_with_options(
            #[cfg(unix)]
            None,
            Some(&tmp_dir),
            "",
            false,
            false,
            protector,
        )
        .expect("start live VPN");

        let _ = android_activate_profile_core(&tmp_dir, &id_b).expect("activate B live");
        let (_, engine) = live_runtime_and_engine().expect("live engine");
        let logs = engine.hub().important_logs();
        assert!(
            logs.iter()
                .any(|l| l.payload.contains("Activated profile '")
                    && l.payload.contains("fake-ip=198.18.0.1/16")),
            "expected profile activation log in important_logs, got: {logs:?}"
        );

        assert!(stop_android_vpn_core());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
