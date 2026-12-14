use std::{collections::HashMap, net::IpAddr, path::Path, sync::Arc};

use rustls::pki_types::CertificateDer;
use url::Url;
use uuid::Uuid;

use super::{
    CreateProfileSpec, INDEX_FILE, ImportInputKind, ManualNodesOverlay, NodeMutationReport,
    ProfileKind, ProfileManager, ProfileMetadata, RulePreset, SubscriptionUserInfo,
    attach_nodes_and_update_selections, classify_import_input, classify_rule_preset,
    collect_group_attachments_for_node, collect_taken_names, deduplicate_config_in_place,
    default_selected_groups_for_config, extract_clash_deeplink_name,
    fetch_subscription_http_with_proxy, insert_before_builtins, is_smart_cn_rule_list, now_unix_ms,
    parse_subscription_payload_with_compat, primary_proxy_group_for_config,
    redact_subscription_url, save_index_atomic, synthesize_config_from_uris_with_compat,
    uniquify_node_name, write_atomic_with_backup,
};
use crate::{
    config::{
        ClashConfig, CompatibilityReport, ProxyGroupConfig, ProxyGroupType, RuleSanitizationReport,
        effective_match_only_target,
        uri::{parse_subscription_uris_best_effort, proxy_node_dedup_key, redact_sensitive_text},
    },
    dns::FakeIpDnsEngine,
    engine::{ProxyEngine, build_outbounds_with_dns},
    error::{ProxyError, Result},
    inbound::mixed::MixedInboundPolicy,
    router::Router,
};

/// Dry-run validate a `ClashConfig` with full runtime context (`extra_ca_der`, `state_dir`,
/// `mmdb_path`), mirroring `ProxyEngine::transition_config_locked` (config validation,
/// YAML pre-flight serialization, `MixedInboundPolicy`, `FakeIpDnsEngine`, DNS-wired outbounds,
/// optional `MmdbReader`, and `Router::with_providers_mmdb_and_state_dir`).
pub fn validate_profile_config_with_context(
    cfg: &ClashConfig,
    extra_ca_der: &[CertificateDer<'static>],
    state_dir: Option<&Path>,
    mmdb_path: Option<&Path>,
) -> Result<(usize, usize)> {
    cfg.validate()?;
    let _ = cfg.to_disk_yaml_string()?;
    let _ =
        MixedInboundPolicy::from_config(cfg.allow_lan, &cfg.authentication, &cfg.lan_allowed_ips)?;
    let dns = Arc::new(FakeIpDnsEngine::with_extra_ca(
        &cfg.dns_with_merged_hosts(),
        extra_ca_der,
    )?);
    let outbounds = build_outbounds_with_dns(&cfg.proxies, extra_ca_der, Some(Arc::clone(&dns)))?;
    let mmdb = if let Some(explicit) = mmdb_path {
        Some(Arc::new(crate::router::mmdb::MmdbReader::from_file(
            explicit,
        )?))
    } else if let Some(ref p) = cfg.mmdb_path
        && !p.trim().is_empty()
    {
        Some(Arc::new(crate::router::mmdb::MmdbReader::from_file(
            p.trim(),
        )?))
    } else {
        None
    };
    let router = Router::with_providers_mmdb_and_state_dir(
        cfg.mode,
        outbounds,
        &cfg.proxy_groups,
        &cfg.rules,
        &cfg.rule_providers,
        mmdb,
        state_dir,
        dns,
    )?;
    Ok((cfg.proxies.len(), router.rules_snapshot().len()))
}

/// Pure in-memory prepared state for a subscription refresh (Phase 1 of 2-phase transaction).
/// Creating a `PreparedRefresh` performs ZERO disk writes and ZERO index mutations.
#[derive(Clone, Debug)]
pub struct PreparedRefresh {
    pub profile_id: String,
    pub profile_name: String,
    pub config: ClashConfig,
    pub yaml: String,
    pub userinfo: Option<SubscriptionUserInfo>,
    pub compatibility_report: CompatibilityReport,
    pub rule_sanitization: Option<RuleSanitizationReport>,
    pub proxy_count: usize,
    pub rule_count: usize,
    pub manual_proxy_count: usize,
    pub detected_preset: RulePreset,
    pub fresh_custom_backup: Option<Vec<String>>,
    pub smart_cn_applied: bool,
    pub selected_groups: HashMap<String, String>,
    pub is_active: bool,
    pub prev_config: Option<ClashConfig>,
}

/// Pure in-memory prepared state for updating a profile's YAML (Phase 1 of 2-phase transaction).
/// Creating a `PreparedYamlUpdate` performs ZERO disk writes and ZERO index mutations.
#[derive(Clone, Debug)]
pub struct PreparedYamlUpdate {
    pub profile_id: String,
    pub config: ClashConfig,
    pub yaml: String,
    pub proxy_count: usize,
    pub rule_count: usize,
    pub detected_preset: RulePreset,
    pub selected_groups: HashMap<String, String>,
    pub is_active: bool,
}

/// Pure in-memory prepared state for switching the active profile (Phase 1 of 2-phase transaction).
/// Creating a `PreparedActivation` performs ZERO disk writes and ZERO index mutations.
#[derive(Clone, Debug)]
pub struct PreparedActivation {
    pub profile_id: String,
    pub profile_name: String,
    pub config: ClashConfig,
    pub proxy_count: usize,
    pub rule_count: usize,
    pub manual_proxy_count: usize,
    pub selected_groups: HashMap<String, String>,
}

/// Pure in-memory prepared state for creating a new profile (Phase 1 of 2-phase transaction).
/// Creating a `PreparedCreate` performs ZERO disk writes, ZERO vault writes, and ZERO index mutations.
#[derive(Clone, Debug)]
pub struct PreparedCreate {
    pub profile_id: String,
    pub raw_subscription_url: Option<String>,
    pub meta: ProfileMetadata,
    pub config: ClashConfig,
    pub yaml: String,
    pub compatibility_report: CompatibilityReport,
    pub rule_sanitization: Option<RuleSanitizationReport>,
    pub activate: bool,
}

/// Result returned by [`refresh_profile_transactional`].
#[derive(Clone, Debug)]
pub struct RefreshTransactionResult {
    pub profile: ProfileMetadata,
    pub config: ClashConfig,
    pub is_active: bool,
    pub compatibility_report: CompatibilityReport,
    pub rule_sanitization: Option<RuleSanitizationReport>,
    pub prev_config: Option<ClashConfig>,
}

/// Result returned by [`create_profile_transactional`].
#[derive(Clone, Debug)]
pub struct CreateTransactionResult {
    pub profile: ProfileMetadata,
    pub activated_config: Option<ClashConfig>,
    pub config: ClashConfig,
    pub compatibility_report: CompatibilityReport,
    pub rule_sanitization: Option<RuleSanitizationReport>,
}

impl ProfileManager {
    fn effective_validation_state_dir(
        &self,
        explicit: Option<&Path>,
    ) -> Option<std::path::PathBuf> {
        if let Some(p) = explicit
            && !p.as_os_str().is_empty()
        {
            return Some(p.to_path_buf());
        }
        let own = self.state_dir();
        if !own.as_os_str().is_empty() {
            Some(own)
        } else {
            None
        }
    }

    fn live_router_selections(&self) -> HashMap<String, String> {
        self.router_slot
            .read()
            .as_ref()
            .and_then(|w| w.upgrade())
            .map(|slot| slot.read().manual_selections_snapshot())
            .unwrap_or_default()
    }

    /// Record a profile refresh/activation error on `p.last_error` and update backoff state
    /// under lock without clobbering concurrent edits to any other fields or profiles.
    pub fn record_profile_error(&self, id: &str, err: &str) {
        self.last_attempt_ms
            .lock()
            .insert(id.to_string(), now_unix_ms());
        let mut safe_err = redact_sensitive_text(err);
        if let Ok(Some(raw_url)) = self.vault.get_secret(&Self::sub_vault_key(id))
            && !raw_url.is_empty()
        {
            safe_err = safe_err.replace(&raw_url, "***REDACTED_URL***");
        }
        let cleaned = ProxyError::config_clean(safe_err).to_string();
        let mut idx = self.index.lock();
        let mut found = false;
        for p in &mut idx.profiles {
            if p.id == id {
                p.last_error = Some(cleaned.clone());
                found = true;
                break;
            }
        }
        if found && let Err(e) = save_index_atomic(&self.profiles_dir.join(INDEX_FILE), &idx) {
            tracing::warn!("failed saving profile error state to index: {e}");
        }
    }

    /// Phase 1 (Prepare): Fetch, parse, sanitize, merge manual overlay + rule preset + mode,
    /// and dry-run validate a subscription refresh **purely in memory with ZERO disk writes
    /// and ZERO index mutation**.
    pub async fn prepare_refresh_subscription(
        &self,
        id: &str,
        strict_compat: bool,
        state_dir: Option<&Path>,
        mmdb_path: Option<&Path>,
    ) -> Result<PreparedRefresh> {
        let (exists, is_active) = {
            let idx = self.index.lock();
            let meta = idx
                .profiles
                .iter()
                .find(|p| p.id == id)
                .cloned()
                .ok_or_else(|| ProxyError::Config(format!("profile '{id}' not found")))?;
            let active = idx.active_profile_id == id;
            (meta, active)
        };
        if exists.kind != ProfileKind::Subscription {
            return Err(ProxyError::Config(format!(
                "profile '{}' is not an HTTPS subscription profile",
                exists.name
            )));
        }

        let raw_url = self
            .vault
            .get_secret(&Self::sub_vault_key(id))
            .map_err(ProxyError::Io)?
            .ok_or_else(|| {
                ProxyError::Config(format!(
                    "subscription URL missing from OS SecretVault for profile '{id}'"
                ))
            })?;

        let eff_state_dir = self.effective_validation_state_dir(state_dir);
        let fallback_proxy = self.fallback_proxy_outbound();

        let (body, uinfo) = fetch_subscription_http_with_proxy(
            &raw_url,
            &self.extra_ca_der,
            fallback_proxy.as_ref(),
        )
        .await
        .map_err(|e| {
            ProxyError::config_clean(
                redact_sensitive_text(&e.to_string()).replace(&raw_url, "***REDACTED_URL***"),
            )
        })?;

        let (mut cfg, mut yaml, mut compat, mut rule_report) =
            parse_subscription_payload_with_compat(
                &body,
                &self.extra_ca_der,
                eff_state_dir.as_deref(),
                mmdb_path,
                strict_compat,
            )
            .map_err(|e| {
                ProxyError::config_clean(
                    redact_sensitive_text(&e.to_string()).replace(&raw_url, "***REDACTED_URL***"),
                )
            })?;

        let prev_cfg = self.load_profile_config_by_id(id);
        let mut cfg_mutated = false;

        let overlay = self.load_manual_overlay(id);
        if !overlay.proxies.is_empty() {
            let mut manual_names = Vec::with_capacity(overlay.proxies.len());
            for manual_node in &overlay.proxies {
                if let Some(pos) = cfg
                    .proxies
                    .iter()
                    .position(|p| p.name() == manual_node.name())
                {
                    cfg.proxies[pos] = manual_node.clone();
                } else {
                    cfg.proxies.push(manual_node.clone());
                }
                manual_names.push(manual_node.name().to_string());
            }
            attach_nodes_and_update_selections(
                &mut cfg,
                &manual_names,
                &mut HashMap::new(),
                None,
                false,
            );
            for (m_name, extra_groups) in &overlay.group_attachments {
                for grp_name in extra_groups {
                    if let Some(grp) = cfg.proxy_groups.iter_mut().find(|g| &g.name == grp_name)
                        && !grp.proxies.iter().any(|m| m == m_name)
                    {
                        insert_before_builtins(&mut grp.proxies, m_name);
                    }
                }
            }
            cfg_mutated = true;
        }
        let manual_proxy_count = overlay.proxies.len();

        let mut fresh_custom_backup: Option<Vec<String>> = None;
        let mut smart_cn_applied = false;
        if exists.rule_preset == Some(RulePreset::SmartCn) && !is_smart_cn_rule_list(&cfg) {
            fresh_custom_backup = Some(cfg.rules.clone());
            if cfg.proxy_groups.is_empty() {
                let mut proxies: Vec<String> =
                    cfg.proxies.iter().map(|n| n.name().to_string()).collect();
                proxies.push("DIRECT".to_string());
                cfg.proxy_groups.push(ProxyGroupConfig {
                    name: "PROXY".to_string(),
                    group_type: ProxyGroupType::Select,
                    proxies,
                    url: "http://www.gstatic.com/generate_204".to_string(),
                    interval: 300,
                    tolerance: 50,
                    strategy: None,
                });
            }
            let primary = primary_proxy_group_for_config(&cfg);
            cfg.rules = ClashConfig::smart_cn_rules_for_group(&primary);
            if cfg.dns.direct_nameserver.is_empty() {
                cfg.dns.direct_nameserver = crate::config::default_smart_cn_direct_nameservers();
            }
            smart_cn_applied = true;
            rule_report = None;
            compat.filtered_rule_count = 0;
            compat.rewritten_rules.clear();
            compat.pruned_rule_providers.clear();
            compat.match_only_fallback = false;
            compat.match_only_fallback_target = effective_match_only_target(&cfg);
            cfg_mutated = true;
        }

        if let Some(ref prev) = prev_cfg
            && cfg.mode != prev.mode
        {
            cfg.mode = prev.mode;
            cfg_mutated = true;
        }

        if cfg_mutated {
            yaml = cfg.to_yaml_string()?;
        }

        let (proxy_count, rule_count) = validate_profile_config_with_context(
            &cfg,
            &self.extra_ca_der,
            eff_state_dir.as_deref(),
            mmdb_path,
        )
        .map_err(|e| {
            ProxyError::config_clean(
                redact_sensitive_text(&e.to_string()).replace(&raw_url, "***REDACTED_URL***"),
            )
        })?;

        let mut prev_selected = exists.selected_groups.clone();
        if is_active {
            for (k, v) in self.live_router_selections() {
                prev_selected.insert(k, v);
            }
        }
        let selected_groups = default_selected_groups_for_config(&cfg, &prev_selected);
        let detected_preset = classify_rule_preset(&cfg);

        Ok(PreparedRefresh {
            profile_id: id.to_string(),
            profile_name: exists.name,
            config: cfg,
            yaml,
            userinfo: uinfo,
            compatibility_report: compat,
            rule_sanitization: rule_report,
            proxy_count,
            rule_count,
            manual_proxy_count,
            detected_preset,
            fresh_custom_backup,
            smart_cn_applied,
            selected_groups,
            is_active,
            prev_config: prev_cfg,
        })
    }

    /// Phase 3 (Commit): Atomically write the prepared subscription YAML to disk and apply a
    /// targeted index update under lock, never clobbering concurrent edits to profile settings
    /// or other profiles.
    pub fn commit_prepared_refresh(&self, prepared: PreparedRefresh) -> Result<ProfileMetadata> {
        {
            let idx = self.index.lock();
            if !idx.profiles.iter().any(|p| p.id == prepared.profile_id) {
                return Err(ProxyError::Config(format!(
                    "profile '{}' was deleted before refresh commit",
                    prepared.profile_id
                )));
            }
        }

        write_atomic_with_backup(
            &self.profile_yaml_path(&prepared.profile_id),
            &prepared.yaml,
        )?;
        self.last_attempt_ms.lock().remove(&prepared.profile_id);

        let live_router_sel = self.live_router_selections();
        let mut idx = self.index.lock();
        let is_still_active = idx.active_profile_id == prepared.profile_id;
        let p = idx
            .profiles
            .iter_mut()
            .find(|p| p.id == prepared.profile_id)
            .ok_or_else(|| {
                ProxyError::Config(format!(
                    "profile '{}' was deleted before refresh commit",
                    prepared.profile_id
                ))
            })?;

        let mut merged_sel = p.selected_groups.clone();
        for (k, v) in &prepared.selected_groups {
            merged_sel.entry(k.clone()).or_insert_with(|| v.clone());
        }
        if is_still_active {
            for (k, v) in &live_router_sel {
                merged_sel.insert(k.clone(), v.clone());
            }
        }

        p.last_updated_ms = now_unix_ms();
        p.last_error = None;
        p.proxy_count = prepared.proxy_count;
        p.group_count = prepared.config.proxy_groups.len();
        p.manual_proxy_count = prepared.manual_proxy_count;
        p.rule_count = prepared.rule_count;
        p.apply_compat_report(
            &prepared.config,
            Some(&prepared.compatibility_report),
            prepared.smart_cn_applied,
        );
        p.rule_preset = Some(prepared.detected_preset);
        if let Some(backup) = prepared.fresh_custom_backup {
            p.custom_rules_backup = backup;
        } else if prepared.detected_preset == RulePreset::Custom {
            p.custom_rules_backup = prepared.config.rules.clone();
        }
        p.selected_groups = default_selected_groups_for_config(&prepared.config, &merged_sel);
        if prepared.userinfo.is_some() {
            p.userinfo = prepared.userinfo;
        }
        let updated_meta = p.clone();
        save_index_atomic(&self.profiles_dir.join(INDEX_FILE), &idx)?;
        Ok(updated_meta)
    }

    /// Phase 1 (Prepare): Parse, restore redacted secrets, and dry-run validate a raw YAML
    /// update for profile `id` purely in memory with ZERO disk writes and ZERO index mutation.
    pub fn prepare_yaml_update(
        &self,
        id: &str,
        raw_yaml: &str,
        state_dir: Option<&Path>,
        mmdb_path: Option<&Path>,
    ) -> Result<PreparedYamlUpdate> {
        self.prepare_yaml_update_with_fallback(id, raw_yaml, None, state_dir, mmdb_path)
    }

    pub fn prepare_yaml_update_with_fallback(
        &self,
        id: &str,
        raw_yaml: &str,
        live_fallback_cfg: Option<&ClashConfig>,
        state_dir: Option<&Path>,
        mmdb_path: Option<&Path>,
    ) -> Result<PreparedYamlUpdate> {
        let (exists, is_active) = {
            let idx = self.index.lock();
            let meta = idx
                .profiles
                .iter()
                .find(|p| p.id == id)
                .cloned()
                .ok_or_else(|| ProxyError::Config(format!("profile '{id}' not found")))?;
            (meta, idx.active_profile_id == id)
        };

        let prev_cfg = self.load_profile_config_by_id(id);
        let mut parsed = ClashConfig::from_yaml_str_unchecked(raw_yaml)
            .map_err(|e| ProxyError::config_clean(redact_sensitive_text(&e.to_string())))?;
        if let Some(ref prev) = prev_cfg {
            parsed.restore_redacted_from(prev);
        }
        if let Some(live_prev) = live_fallback_cfg {
            parsed.restore_redacted_from(live_prev);
        }
        parsed.normalize_secret();

        let eff_state_dir = self.effective_validation_state_dir(state_dir);
        let (proxy_count, rule_count) = validate_profile_config_with_context(
            &parsed,
            &self.extra_ca_der,
            eff_state_dir.as_deref(),
            mmdb_path,
        )
        .map_err(|e| ProxyError::config_clean(redact_sensitive_text(&e.to_string())))?;

        let yaml = parsed.to_disk_yaml_string()?;
        let mut merged_sel = exists.selected_groups;
        if is_active {
            for (k, v) in self.live_router_selections() {
                merged_sel.insert(k, v);
            }
        }
        let selected_groups = default_selected_groups_for_config(&parsed, &merged_sel);
        let detected_preset = classify_rule_preset(&parsed);

        Ok(PreparedYamlUpdate {
            profile_id: id.to_string(),
            config: parsed,
            yaml,
            proxy_count,
            rule_count,
            detected_preset,
            selected_groups,
            is_active,
        })
    }

    /// Phase 3 (Commit): Atomically write a prepared YAML update, sync any manual overlay,
    /// and apply a targeted index update under lock.
    pub fn commit_prepared_yaml_update(
        &self,
        prepared: PreparedYamlUpdate,
        selections_hint: Option<&HashMap<String, String>>,
    ) -> Result<ProfileMetadata> {
        {
            let idx = self.index.lock();
            if !idx.profiles.iter().any(|p| p.id == prepared.profile_id) {
                return Err(ProxyError::Config(format!(
                    "profile '{}' not found",
                    prepared.profile_id
                )));
            }
        }

        let path = self.profile_yaml_path(&prepared.profile_id);
        write_atomic_with_backup(&path, &prepared.yaml)?;

        let mut overlay = self.load_manual_overlay(&prepared.profile_id);
        if !overlay.proxies.is_empty() {
            let mut synced_proxies = Vec::with_capacity(overlay.proxies.len());
            let mut synced_attachments = HashMap::new();
            for existing_manual in &overlay.proxies {
                if let Some(in_cfg) = prepared
                    .config
                    .proxies
                    .iter()
                    .find(|n| n.name() == existing_manual.name())
                {
                    let mut updated = in_cfg.clone();
                    updated.restore_credentials_from(existing_manual);
                    let groups =
                        collect_group_attachments_for_node(&prepared.config, updated.name());
                    if !groups.is_empty() {
                        synced_attachments.insert(updated.name().to_string(), groups);
                    }
                    synced_proxies.push(updated);
                }
            }
            overlay.proxies = synced_proxies;
            overlay.group_attachments = synced_attachments;
            self.save_manual_overlay(&prepared.profile_id, &overlay)?;
        }
        let manual_proxy_count = overlay.proxies.len();

        let mut idx = self.index.lock();
        let p = idx
            .profiles
            .iter_mut()
            .find(|p| p.id == prepared.profile_id)
            .ok_or_else(|| {
                ProxyError::Config(format!("profile '{}' not found", prepared.profile_id))
            })?;

        let mut merged = p.selected_groups.clone();
        for (k, v) in &prepared.selected_groups {
            merged.entry(k.clone()).or_insert_with(|| v.clone());
        }
        if let Some(hint) = selections_hint {
            for (k, v) in hint {
                merged.insert(k.clone(), v.clone());
            }
        }
        p.selected_groups = default_selected_groups_for_config(&prepared.config, &merged);
        p.proxy_count = prepared.proxy_count;
        p.group_count = prepared.config.proxy_groups.len();
        p.manual_proxy_count = manual_proxy_count;
        p.rule_count = prepared.rule_count;
        if p.kind != ProfileKind::Subscription {
            p.last_updated_ms = now_unix_ms();
        }
        p.last_error = None;
        p.apply_compat_report(&prepared.config, None, false);
        p.rule_preset = Some(prepared.detected_preset);
        if prepared.detected_preset == RulePreset::Custom {
            p.custom_rules_backup = prepared.config.rules.clone();
        }
        let updated = p.clone();
        if prepared.proxy_count > 0 {
            idx.onboarding_completed = true;
        }
        save_index_atomic(&self.profiles_dir.join(INDEX_FILE), &idx)?;
        Ok(updated)
    }

    /// Phase 1 (Prepare): Read (with automatic `.yaml.bak` recovery) and validate a profile
    /// before switching `active_profile_id`, with ZERO index mutation.
    pub fn prepare_activate_profile(
        &self,
        id: &str,
        state_dir: Option<&Path>,
        mmdb_path: Option<&Path>,
    ) -> Result<PreparedActivation> {
        let exists = {
            let idx = self.index.lock();
            idx.profiles
                .iter()
                .find(|p| p.id == id)
                .cloned()
                .ok_or_else(|| ProxyError::Config(format!("profile '{id}' does not exist")))?
        };
        let (_, cfg, _) = self.read_profile_yaml(id)?;
        let eff_state_dir = self.effective_validation_state_dir(state_dir);
        let (proxy_count, rule_count) = validate_profile_config_with_context(
            &cfg,
            &self.extra_ca_der,
            eff_state_dir.as_deref(),
            mmdb_path,
        )?;
        let manual_proxy_count = self.load_manual_overlay(id).proxies.len();
        let selected_groups = default_selected_groups_for_config(&cfg, &exists.selected_groups);

        Ok(PreparedActivation {
            profile_id: id.to_string(),
            profile_name: exists.name,
            config: cfg,
            proxy_count,
            rule_count,
            manual_proxy_count,
            selected_groups,
        })
    }

    /// Phase 3 (Commit): Update `active_profile_id` and targeted profile counters under lock.
    pub fn commit_prepared_activation(
        &self,
        prepared: PreparedActivation,
    ) -> Result<ProfileMetadata> {
        let mut idx = self.index.lock();
        if !idx.profiles.iter().any(|p| p.id == prepared.profile_id) {
            return Err(ProxyError::Config(format!(
                "profile '{}' does not exist",
                prepared.profile_id
            )));
        }
        idx.active_profile_id = prepared.profile_id.clone();
        let mut updated = None;
        if let Some(p) = idx
            .profiles
            .iter_mut()
            .find(|p| p.id == prepared.profile_id)
        {
            p.proxy_count = prepared.proxy_count;
            p.group_count = prepared.config.proxy_groups.len();
            p.manual_proxy_count = prepared.manual_proxy_count;
            p.rule_count = prepared.rule_count;
            p.selected_groups =
                default_selected_groups_for_config(&prepared.config, &p.selected_groups);
            updated = Some(p.clone());
        }
        if prepared.proxy_count > 0 {
            idx.onboarding_completed = true;
        }
        save_index_atomic(&self.profiles_dir.join(INDEX_FILE), &idx)?;
        updated.ok_or_else(|| {
            ProxyError::Config(format!("profile '{}' does not exist", prepared.profile_id))
        })
    }

    /// Phase 1 (Prepare): Fetch/parse/sanitize/validate a brand-new profile purely in memory
    /// with ZERO disk writes, ZERO vault writes, and ZERO index mutations.
    pub async fn prepare_create_profile(
        &self,
        spec: CreateProfileSpec,
        state_dir: Option<&Path>,
        mmdb_path: Option<&Path>,
    ) -> Result<PreparedCreate> {
        let clean_name = spec.name.trim();
        if clean_name.is_empty() {
            return Err(ProxyError::Config("profile name cannot be empty".into()));
        }

        let eff_state_dir = self.effective_validation_state_dir(state_dir);
        let id = format!("prof-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let fallback_proxy = self.fallback_proxy_outbound();

        let (
            kind,
            cfg,
            yaml_str,
            raw_subscription_url,
            redacted_url,
            userinfo,
            compat,
            rule_report,
        ) = if let Some(raw_sub_url) = spec.subscription_url.as_deref().map(str::trim)
            && !raw_sub_url.is_empty()
        {
            let (body, uinfo) = fetch_subscription_http_with_proxy(
                raw_sub_url,
                &self.extra_ca_der,
                fallback_proxy.as_ref(),
            )
            .await
            .map_err(|e| {
                let safe = redact_sensitive_text(&e.to_string())
                    .replace(raw_sub_url, "***REDACTED_URL***");
                ProxyError::config_clean(safe)
            })?;
            let (parsed_cfg, normalized_yaml, compat, r_rep) =
                parse_subscription_payload_with_compat(
                    &body,
                    &self.extra_ca_der,
                    eff_state_dir.as_deref(),
                    mmdb_path,
                    spec.strict_compat,
                )
                .map_err(|e| {
                    ProxyError::config_clean(
                        redact_sensitive_text(&e.to_string())
                            .replace(raw_sub_url, "***REDACTED_URL***"),
                    )
                })?;
            (
                ProfileKind::Subscription,
                parsed_cfg,
                normalized_yaml,
                Some(raw_sub_url.to_string()),
                Some(redact_subscription_url(raw_sub_url)),
                uinfo,
                compat,
                r_rep,
            )
        } else if let Some(raw_uris) = spec.uris.as_deref().map(str::trim)
            && !raw_uris.is_empty()
        {
            let (parsed_cfg, compat) =
                synthesize_config_from_uris_with_compat(raw_uris, spec.strict_compat)
                    .map_err(|e| ProxyError::config_clean(redact_sensitive_text(&e.to_string())))?;
            let yaml = parsed_cfg.to_yaml_string()?;
            (
                ProfileKind::ShareUris,
                parsed_cfg,
                yaml,
                None,
                None,
                None,
                compat,
                None,
            )
        } else if let Some(raw_yaml) = spec.yaml.as_deref().map(str::trim)
            && !raw_yaml.is_empty()
        {
            let (mut parsed_cfg, compat) =
                ClashConfig::from_yaml_str_with_compat(raw_yaml, spec.strict_compat)
                    .map_err(|e| ProxyError::config_clean(redact_sensitive_text(&e.to_string())))?;
            parsed_cfg.tun.enable = false;
            let persisted_yaml = parsed_cfg.to_yaml_string()?;
            let r_rep = compat.rule_sanitization_report();
            (
                ProfileKind::LocalYaml,
                parsed_cfg,
                persisted_yaml,
                None,
                None,
                None,
                compat,
                Some(r_rep),
            )
        } else {
            return Err(ProxyError::Config(
                "must provide one of 'subscription_url', 'uris', or 'yaml'".into(),
            ));
        };

        let (proxy_count, rule_count) = validate_profile_config_with_context(
            &cfg,
            &self.extra_ca_der,
            eff_state_dir.as_deref(),
            mmdb_path,
        )
        .map_err(|e| ProxyError::config_clean(redact_sensitive_text(&e.to_string())))?;

        let selected_groups = default_selected_groups_for_config(&cfg, &HashMap::new());
        let detected_preset = classify_rule_preset(&cfg);
        let custom_rules_backup = if detected_preset == RulePreset::Custom {
            cfg.rules.clone()
        } else {
            Vec::new()
        };
        let mut meta = ProfileMetadata {
            id: id.clone(),
            name: clean_name.to_string(),
            kind,
            subscription_url_redacted: redacted_url,
            auto_update_interval_secs: match spec.auto_update_interval_secs {
                None | Some(0) => None,
                Some(secs) => Some(secs.max(60)),
            },
            last_updated_ms: now_unix_ms(),
            last_error: None,
            userinfo,
            proxy_count,
            manual_proxy_count: 0,
            group_count: cfg.proxy_groups.len(),
            rule_count,
            last_skipped_count: 0,
            last_filtered_rule_count: 0,
            last_emptied_group_count: 0,
            last_pruned_provider_count: 0,
            last_rewritten_rule_count: 0,
            last_downgraded_group_count: 0,
            match_only_fallback_target: None,
            selected_groups,
            rule_preset: Some(detected_preset),
            custom_rules_backup,
        };
        meta.apply_compat_report(&cfg, Some(&compat), false);

        Ok(PreparedCreate {
            profile_id: id,
            raw_subscription_url,
            meta,
            config: cfg,
            yaml: yaml_str,
            compatibility_report: compat,
            rule_sanitization: rule_report,
            activate: spec.activate,
        })
    }

    /// Phase 3 (Commit): Store subscription secret in vault (if applicable), write `<id>.yaml`
    /// atomically, and append the new profile to `profiles_index.json` under lock.
    pub fn commit_prepared_create(&self, prepared: PreparedCreate) -> Result<ProfileMetadata> {
        if let Some(ref raw_sub_url) = prepared.raw_subscription_url {
            self.vault
                .put_secret(&Self::sub_vault_key(&prepared.profile_id), raw_sub_url)
                .map_err(ProxyError::Io)?;
        }
        if let Err(err) = write_atomic_with_backup(
            &self.profile_yaml_path(&prepared.profile_id),
            &prepared.yaml,
        ) {
            if prepared.raw_subscription_url.is_some() {
                let _ = self
                    .vault
                    .delete_secret(&Self::sub_vault_key(&prepared.profile_id));
            }
            return Err(err);
        }

        let mut idx = self.index.lock();
        idx.profiles.push(prepared.meta.clone());
        if prepared.activate {
            idx.active_profile_id = prepared.profile_id.clone();
        }
        if prepared.meta.proxy_count > 0 {
            idx.onboarding_completed = true;
        }
        save_index_atomic(&self.profiles_dir.join(INDEX_FILE), &idx)?;
        Ok(prepared.meta)
    }
}

fn prepare_live_config_with_secret(engine: &ProxyEngine, cfg: &ClashConfig) -> ClashConfig {
    let prev_snap = engine.config_snapshot();
    let prev_is_ephemeral = prev_snap.is_ephemeral_secret;
    let prev_secret = prev_snap.secret.filter(|s| !s.trim().is_empty());
    let mut live_cfg = cfg.clone();
    if live_cfg.secret.as_deref().unwrap_or("").trim().is_empty() {
        live_cfg.secret = prev_secret;
        live_cfg.is_ephemeral_secret = prev_is_ephemeral;
    }
    live_cfg
}

fn engine_state_dir_opt(engine: &ProxyEngine) -> Option<std::path::PathBuf> {
    let d = engine.state_dir();
    (!d.as_os_str().is_empty()).then_some(d)
}

/// Shared 2-phase transactional subscription refresh:
/// **Prepare (memory) -> Activate live engine (if active) -> Commit disk+index**.
///
/// On any fetch, parse, `strict_compat`, validation, or live activation failure:
/// - `<id>.yaml` on disk is NEVER touched;
/// - concurrent edits to this or any other profile are NEVER clobbered;
/// - `p.last_error` is recorded cleanly on the target profile.
pub async fn refresh_profile_transactional(
    engine: &ProxyEngine,
    mgr: &ProfileManager,
    id: &str,
    strict_compat: bool,
) -> Result<RefreshTransactionResult> {
    let state_dir = engine_state_dir_opt(engine);
    let prepared = match mgr
        .prepare_refresh_subscription(id, strict_compat, state_dir.as_deref(), None)
        .await
    {
        Ok(p) => p,
        Err(err) => {
            mgr.record_profile_error(id, &err.to_string());
            return Err(err);
        }
    };

    let is_active = mgr.active_profile_id() == id;
    let prev_live_snap = engine.config_snapshot();
    let prev_live_sel = engine.router().manual_selections_snapshot();

    if is_active && !engine.demo_info().enabled {
        let live_cfg = prepare_live_config_with_secret(engine, &prepared.config);
        if let Err(err) = engine
            .activate_profile_config_with_selections(live_cfg, Some(&prepared.selected_groups))
            .await
        {
            mgr.record_profile_error(id, &err.to_string());
            return Err(err);
        }
    }

    let config = prepared.config.clone();
    let compatibility_report = prepared.compatibility_report.clone();
    let rule_sanitization = prepared.rule_sanitization.clone();
    let prev_config = prepared.prev_config.clone();

    let meta = match mgr.commit_prepared_refresh(prepared) {
        Ok(m) => m,
        Err(err) => {
            // Disk commit failed after live activation: best-effort restore live engine to previous snapshot.
            if is_active && !engine.demo_info().enabled {
                let _ = engine
                    .activate_profile_config_with_selections(prev_live_snap, Some(&prev_live_sel))
                    .await;
            }
            mgr.record_profile_error(id, &err.to_string());
            return Err(err);
        }
    };

    Ok(RefreshTransactionResult {
        profile: meta,
        config,
        is_active,
        compatibility_report,
        rule_sanitization,
        prev_config,
    })
}

/// Shared 2-phase transactional raw YAML save for any profile `id`:
/// **Prepare (memory) -> Activate live engine (if active) -> Commit disk+index**.
pub async fn save_profile_yaml_transactional(
    engine: &ProxyEngine,
    mgr: &ProfileManager,
    id: &str,
    raw_yaml: &str,
) -> Result<(ProfileMetadata, ClashConfig)> {
    let state_dir = engine_state_dir_opt(engine);
    let is_active = mgr.active_profile_id() == id;
    let live_snap = engine.config_snapshot();
    let fallback_ref = is_active.then_some(&live_snap);

    // Phase 1: Pure in-memory parse + redacted secret restore + validation.
    let prepared = mgr.prepare_yaml_update_with_fallback(
        id,
        raw_yaml,
        fallback_ref,
        state_dir.as_deref(),
        None,
    )?;

    if is_active && !engine.demo_info().enabled {
        // Phase 2: Hot-reload live engine FIRST (`reload_yaml` validates and transitions runtime
        // before persisting; if it fails, disk & index were never modified).
        engine.reload_yaml(raw_yaml).await?;

        // Phase 3: If `engine` has no attached ProfileManager (e.g. standalone/FFI caller),
        // commit explicitly to `mgr`; otherwise `reload_yaml` already persisted via `persist_active_yaml`.
        let final_cfg = engine.config_snapshot();
        let meta = if engine.profile_manager().is_none() {
            let live_sel = engine.router().manual_selections_snapshot();
            mgr.commit_prepared_yaml_update(prepared, Some(&live_sel))?
        } else {
            mgr.snapshot()
                .profiles
                .into_iter()
                .find(|p| p.id == id)
                .ok_or_else(|| ProxyError::Config(format!("profile '{id}' not found")))?
        };
        return Ok((meta, final_cfg));
    }

    // Inactive profile (or Demo Sandbox active): commit directly after Phase 1 validation.
    let cfg = prepared.config.clone();
    let meta = mgr.commit_prepared_yaml_update(prepared, None)?;
    Ok((meta, cfg))
}

/// Convenience wrapper saving raw YAML to the currently active profile transactionally.
pub async fn save_active_yaml_transactional(
    engine: &ProxyEngine,
    mgr: &ProfileManager,
    raw_yaml: &str,
) -> Result<(ProfileMetadata, ClashConfig)> {
    let active_id = mgr.active_profile_id();
    save_profile_yaml_transactional(engine, mgr, &active_id, raw_yaml).await
}

/// Shared 2-phase transactional profile activation:
/// **Prepare (read + .bak recovery + validate) -> Activate live engine -> Commit active_profile_id**.
pub async fn activate_profile_transactional(
    engine: &ProxyEngine,
    mgr: &ProfileManager,
    id: &str,
) -> Result<(ProfileMetadata, ClashConfig)> {
    let state_dir = engine_state_dir_opt(engine);
    let prepared = mgr.prepare_activate_profile(id, state_dir.as_deref(), None)?;

    let live_cfg = prepare_live_config_with_secret(engine, &prepared.config);
    engine
        .activate_profile_config_with_selections(live_cfg, Some(&prepared.selected_groups))
        .await?;

    let cfg = prepared.config.clone();
    let meta = mgr.commit_prepared_activation(prepared)?;
    Ok((meta, cfg))
}

/// Shared 2-phase transactional profile creation:
/// **Prepare (memory) -> Activate live engine (if `spec.activate`) -> Commit vault + disk + index**.
pub async fn create_profile_transactional(
    engine: &ProxyEngine,
    mgr: &ProfileManager,
    spec: CreateProfileSpec,
) -> Result<CreateTransactionResult> {
    let state_dir = engine_state_dir_opt(engine);
    let prepared = mgr
        .prepare_create_profile(spec, state_dir.as_deref(), None)
        .await?;

    let activate = prepared.activate;
    let prev_live_snap = engine.config_snapshot();
    let prev_live_sel = engine.router().manual_selections_snapshot();

    if activate {
        let live_cfg = prepare_live_config_with_secret(engine, &prepared.config);
        engine
            .activate_profile_config_with_selections(live_cfg, Some(&prepared.meta.selected_groups))
            .await?;
    }

    let config = prepared.config.clone();
    let compatibility_report = prepared.compatibility_report.clone();
    let rule_sanitization = prepared.rule_sanitization.clone();

    let meta = match mgr.commit_prepared_create(prepared) {
        Ok(m) => m,
        Err(err) => {
            if activate {
                let _ = engine
                    .activate_profile_config_with_selections(prev_live_snap, Some(&prev_live_sel))
                    .await;
            }
            return Err(err);
        }
    };

    Ok(CreateTransactionResult {
        profile: meta,
        activated_config: activate.then(|| config.clone()),
        config,
        compatibility_report,
        rule_sanitization,
    })
}

/// Shared 2-phase transactional unified import supporting Share URIs, Base64 URI lists,
/// Clash YAML, and HTTPS subscription URLs with optional `strict_compat`.
#[allow(clippy::too_many_arguments)]
pub async fn import_unified_transactional(
    engine: &ProxyEngine,
    mgr: &ProfileManager,
    raw_input: &str,
    profile_name_hint: Option<&str>,
    deduplicate: bool,
    auto_select: bool,
    auto_update_interval_secs: Option<u64>,
    strict_compat: bool,
) -> Result<NodeMutationReport> {
    let (kind, normalized) = classify_import_input(raw_input)
        .map_err(|e| ProxyError::config_clean(redact_sensitive_text(&e.to_string())))?;
    let deeplink_name = extract_clash_deeplink_name(raw_input);
    let effective_name_hint = profile_name_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(deeplink_name.as_deref());
    let state_dir = engine_state_dir_opt(engine);

    match kind {
        ImportInputKind::ShareUris | ImportInputKind::Base64UriList => {
            let (parsed_nodes, skipped_unsupported) =
                parse_subscription_uris_best_effort(&normalized)
                    .map_err(|e| ProxyError::config_clean(redact_sensitive_text(&e.to_string())))?;
            let compat = CompatibilityReport::from_skipped_proxies(skipped_unsupported.clone());
            if strict_compat {
                compat.check_strict()?;
            }

            let (mut cfg, path) = mgr.load_active_config()?;
            let mut existing_dedup: HashMap<String, String> = cfg
                .proxies
                .iter()
                .map(|n| (proxy_node_dedup_key(n), n.name().to_string()))
                .collect();

            let mut taken_names = collect_taken_names(&cfg);
            let mut added_names = Vec::new();
            let mut skipped_duplicates = 0usize;
            let mut first_matched_existing: Option<String> = None;

            for mut node in parsed_nodes {
                let dkey = proxy_node_dedup_key(&node);
                if deduplicate && let Some(existing_name) = existing_dedup.get(&dkey) {
                    skipped_duplicates += 1;
                    if first_matched_existing.is_none() {
                        first_matched_existing = Some(existing_name.clone());
                    }
                    continue;
                }
                let unique_name = uniquify_node_name(node.name().trim(), &taken_names);
                node.set_name(unique_name.clone());
                taken_names.insert(unique_name.clone());
                existing_dedup.insert(dkey, unique_name.clone());
                added_names.push(unique_name);
                cfg.proxies.push(node);
            }

            let preferred_target = added_names.first().cloned().or(first_matched_existing);
            let mut selected_groups = mgr.active_selected_groups();
            attach_nodes_and_update_selections(
                &mut cfg,
                &added_names,
                &mut selected_groups,
                preferred_target.as_deref(),
                auto_select,
            );

            let (proxy_count, rule_count) = validate_profile_config_with_context(
                &cfg,
                &mgr.extra_ca_der,
                state_dir.as_deref(),
                None,
            )
            .map_err(|e| ProxyError::config_clean(redact_sensitive_text(&e.to_string())))?;
            let yaml = cfg.to_yaml_string()?;

            // Phase 2: Activate live engine BEFORE writing disk or index.
            let live_cfg = prepare_live_config_with_secret(engine, &cfg);
            engine
                .activate_profile_config_with_selections(live_cfg, Some(&selected_groups))
                .await?;

            // Phase 3: Commit disk + overlay + index.
            write_atomic_with_backup(&path, &yaml)?;
            let active_id = mgr.active_profile_id();
            let mut overlay = mgr.load_manual_overlay(&active_id);
            for added_name in &added_names {
                if let Some(node_cfg) = cfg.proxies.iter().find(|n| n.name() == added_name) {
                    if let Some(existing) =
                        overlay.proxies.iter_mut().find(|n| n.name() == added_name)
                    {
                        *existing = node_cfg.clone();
                    } else {
                        overlay.proxies.push(node_cfg.clone());
                    }
                    let groups = collect_group_attachments_for_node(&cfg, added_name);
                    if !groups.is_empty() {
                        overlay.group_attachments.insert(added_name.clone(), groups);
                    }
                }
            }
            mgr.save_manual_overlay(&active_id, &overlay)?;
            let manual_proxy_count = overlay.proxies.len();

            {
                let mut idx = mgr.index.lock();
                if let Some(p) = idx.profiles.iter_mut().find(|p| p.id == active_id) {
                    if p.kind == ProfileKind::Starter && proxy_count > 0 {
                        p.kind = ProfileKind::ShareUris;
                    }
                    p.proxy_count = proxy_count;
                    p.group_count = cfg.proxy_groups.len();
                    p.manual_proxy_count = manual_proxy_count;
                    p.rule_count = rule_count;
                    p.last_skipped_count = skipped_unsupported.len();
                    if p.kind != ProfileKind::Subscription {
                        p.last_updated_ms = now_unix_ms();
                    }
                    p.last_error = None;
                    p.selected_groups = selected_groups.clone();
                }
                if proxy_count > 0 {
                    idx.onboarding_completed = true;
                }
                save_index_atomic(&mgr.profiles_dir.join(INDEX_FILE), &idx)?;
            }

            Ok(NodeMutationReport {
                input_kind: Some(kind),
                added_nodes: added_names,
                updated_node: None,
                removed_nodes: Vec::new(),
                skipped_duplicates,
                skipped_unsupported,
                rule_sanitization: None,
                compatibility_report: Some(compat),
                total_nodes: cfg.proxies.len(),
                selected_groups,
                config: cfg,
            })
        }
        ImportInputKind::ClashYaml => {
            let (mut cfg, mut compat) =
                ClashConfig::from_yaml_str_with_compat(&normalized, strict_compat)
                    .map_err(|e| ProxyError::config_clean(redact_sensitive_text(&e.to_string())))?;
            cfg.tun.enable = false;
            let mut skipped_duplicates = 0usize;
            if deduplicate {
                let (removed, _) = deduplicate_config_in_place(&mut cfg, &mut HashMap::new());
                skipped_duplicates = removed.len();
                let eff_match = effective_match_only_target(&cfg);
                compat.match_only_fallback = eff_match.is_some();
                if eff_match.is_some() {
                    compat.match_only_fallback_target = eff_match;
                }
            }
            let rule_report = compat.rule_sanitization_report();
            let skipped_unsupported = compat.skipped_proxies.clone();

            let (proxy_count, rule_count) = validate_profile_config_with_context(
                &cfg,
                &mgr.extra_ca_der,
                state_dir.as_deref(),
                None,
            )
            .map_err(|e| ProxyError::config_clean(redact_sensitive_text(&e.to_string())))?;
            let added_nodes: Vec<String> =
                cfg.proxies.iter().map(|n| n.name().to_string()).collect();

            let active_id = mgr.active_profile_id();
            let (was_empty_starter, active_is_subscription) = {
                let idx = mgr.index.lock();
                let active_meta = idx.profiles.iter().find(|p| p.id == active_id);
                (
                    active_meta.is_some_and(|p| p.proxy_count == 0),
                    active_meta.is_some_and(|p| p.kind == ProfileKind::Subscription),
                )
            };
            let new_profile_fallback_name = if effective_name_hint.is_none()
                && (active_is_subscription || (!auto_select && !was_empty_starter))
            {
                let idx = mgr.index.lock();
                let mut n = 1usize;
                loop {
                    let candidate = if n == 1 {
                        "Local YAML".to_string()
                    } else {
                        format!("Local YAML ({n})")
                    };
                    if !idx.profiles.iter().any(|p| p.name == candidate) {
                        break Some(candidate);
                    }
                    n += 1;
                }
            } else {
                None
            };

            if let Some(name_to_create) = effective_name_hint
                .map(ToOwned::to_owned)
                .or(new_profile_fallback_name)
            {
                let should_activate = auto_select || was_empty_starter;
                let yaml_out = cfg.to_yaml_string()?;
                let id = format!("prof-{}", &Uuid::new_v4().simple().to_string()[..12]);
                let selected_groups = default_selected_groups_for_config(&cfg, &HashMap::new());
                let detected_preset = classify_rule_preset(&cfg);
                let custom_rules_backup = if detected_preset == RulePreset::Custom {
                    cfg.rules.clone()
                } else {
                    Vec::new()
                };
                let mut meta = ProfileMetadata {
                    id: id.clone(),
                    name: name_to_create,
                    kind: ProfileKind::LocalYaml,
                    subscription_url_redacted: None,
                    auto_update_interval_secs: None,
                    last_updated_ms: now_unix_ms(),
                    last_error: None,
                    userinfo: None,
                    proxy_count,
                    manual_proxy_count: 0,
                    group_count: cfg.proxy_groups.len(),
                    rule_count,
                    last_skipped_count: 0,
                    last_filtered_rule_count: 0,
                    last_emptied_group_count: 0,
                    last_pruned_provider_count: 0,
                    last_rewritten_rule_count: 0,
                    last_downgraded_group_count: 0,
                    match_only_fallback_target: None,
                    selected_groups: selected_groups.clone(),
                    rule_preset: Some(detected_preset),
                    custom_rules_backup,
                };
                meta.apply_compat_report(&cfg, Some(&compat), false);

                let prepared = PreparedCreate {
                    profile_id: id,
                    raw_subscription_url: None,
                    meta,
                    config: cfg.clone(),
                    yaml: yaml_out,
                    compatibility_report: compat.clone(),
                    rule_sanitization: Some(rule_report.clone()),
                    activate: should_activate,
                };
                if should_activate {
                    let live_cfg = prepare_live_config_with_secret(engine, &prepared.config);
                    engine
                        .activate_profile_config_with_selections(
                            live_cfg,
                            Some(&prepared.meta.selected_groups),
                        )
                        .await?;
                }
                let committed_meta = mgr.commit_prepared_create(prepared)?;
                let (report_cfg, report_sel) = if should_activate {
                    (cfg, committed_meta.selected_groups)
                } else {
                    let active_cfg = mgr.load_active_config().map(|(c, _)| c).unwrap_or(cfg);
                    let active_sel = mgr.active_selected_groups();
                    (active_cfg, active_sel)
                };
                let total_nodes = report_cfg.proxies.len();
                return Ok(NodeMutationReport {
                    input_kind: Some(ImportInputKind::ClashYaml),
                    added_nodes,
                    updated_node: None,
                    removed_nodes: Vec::new(),
                    skipped_duplicates,
                    skipped_unsupported,
                    rule_sanitization: Some(rule_report),
                    compatibility_report: Some(compat),
                    total_nodes,
                    selected_groups: report_sel,
                    config: report_cfg,
                });
            }

            let prev_sel = if auto_select || was_empty_starter {
                HashMap::new()
            } else {
                mgr.active_selected_groups()
            };
            let selected_groups = default_selected_groups_for_config(&cfg, &prev_sel);
            let detected_preset = classify_rule_preset(&cfg);
            let yaml_out = cfg.to_yaml_string()?;

            // Phase 2: Activate live engine BEFORE touching disk/index.
            let live_cfg = prepare_live_config_with_secret(engine, &cfg);
            engine
                .activate_profile_config_with_selections(live_cfg, Some(&selected_groups))
                .await?;

            // Phase 3: Commit disk + clear manual overlay + targeted index update.
            let path = mgr.profile_yaml_path(&active_id);
            write_atomic_with_backup(&path, &yaml_out)?;
            mgr.save_manual_overlay(&active_id, &ManualNodesOverlay::default())?;

            {
                let mut idx = mgr.index.lock();
                if let Some(p) = idx.profiles.iter_mut().find(|p| p.id == active_id) {
                    if p.kind == ProfileKind::Starter {
                        p.kind = ProfileKind::LocalYaml;
                    }
                    p.proxy_count = proxy_count;
                    p.group_count = cfg.proxy_groups.len();
                    p.manual_proxy_count = 0;
                    p.rule_count = rule_count;
                    p.apply_compat_report(&cfg, Some(&compat), false);
                    p.last_updated_ms = now_unix_ms();
                    p.last_error = None;
                    p.rule_preset = Some(detected_preset);
                    if detected_preset == RulePreset::Custom {
                        p.custom_rules_backup = cfg.rules.clone();
                    }
                    p.selected_groups = selected_groups.clone();
                }
                if proxy_count > 0 {
                    idx.onboarding_completed = true;
                }
                save_index_atomic(&mgr.profiles_dir.join(INDEX_FILE), &idx)?;
            }

            Ok(NodeMutationReport {
                input_kind: Some(ImportInputKind::ClashYaml),
                added_nodes,
                updated_node: None,
                removed_nodes: Vec::new(),
                skipped_duplicates,
                skipped_unsupported,
                rule_sanitization: Some(rule_report),
                compatibility_report: Some(compat),
                total_nodes: cfg.proxies.len(),
                selected_groups,
                config: cfg,
            })
        }
        ImportInputKind::HttpsSubscriptionUrl => {
            let sub_name = effective_name_hint
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| {
                    Url::parse(&normalized)
                        .ok()
                        .and_then(|u| match u.host() {
                            Some(url::Host::Ipv4(_)) | Some(url::Host::Ipv6(_)) => None,
                            Some(url::Host::Domain(h)) => {
                                let clean = h.trim_start_matches('[').trim_end_matches(']');
                                if clean.parse::<IpAddr>().is_ok() {
                                    None
                                } else {
                                    Some(format!("Sub ({h})"))
                                }
                            }
                            None => None,
                        })
                        .unwrap_or_else(|| "HTTPS Subscription".to_string())
                });

            let effective_interval = match auto_update_interval_secs {
                None => Some(3600),
                Some(0) => None,
                Some(secs) => Some(secs.max(60)),
            };
            let active_id = mgr.active_profile_id();
            let was_empty_starter = {
                let idx = mgr.index.lock();
                idx.profiles
                    .iter()
                    .find(|p| p.id == active_id)
                    .is_some_and(|p| p.proxy_count == 0)
            };
            let should_activate = auto_select || was_empty_starter;

            let created = create_profile_transactional(
                engine,
                mgr,
                CreateProfileSpec {
                    name: sub_name,
                    yaml: None,
                    uris: None,
                    subscription_url: Some(normalized.clone()),
                    auto_update_interval_secs: effective_interval,
                    activate: should_activate,
                    strict_compat,
                },
            )
            .await
            .map_err(|e| {
                let safe = redact_sensitive_text(&e.to_string())
                    .replace(&normalized, "***REDACTED_URL***");
                ProxyError::config_clean(safe)
            })?;

            let skipped_unsupported = created.compatibility_report.skipped_proxies.clone();
            let (added_nodes, cfg, selected_groups) =
                if let Some(new_cfg) = created.activated_config {
                    let added: Vec<String> = new_cfg
                        .proxies
                        .iter()
                        .map(|n| n.name().to_string())
                        .collect();
                    (added, new_cfg, created.profile.selected_groups)
                } else {
                    let added: Vec<String> = created
                        .config
                        .proxies
                        .iter()
                        .map(|n| n.name().to_string())
                        .collect();
                    let active_cfg = mgr
                        .load_active_config()
                        .map(|(c, _)| c)
                        .unwrap_or(created.config);
                    let active_sel = mgr.active_selected_groups();
                    (added, active_cfg, active_sel)
                };
            let total_nodes = cfg.proxies.len();
            Ok(NodeMutationReport {
                input_kind: Some(ImportInputKind::HttpsSubscriptionUrl),
                added_nodes,
                updated_node: None,
                removed_nodes: Vec::new(),
                skipped_duplicates: 0,
                skipped_unsupported,
                rule_sanitization: created.rule_sanitization,
                compatibility_report: Some(created.compatibility_report),
                total_nodes,
                selected_groups,
                config: cfg,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::tls::generate_self_signed_server_config,
        profile::{ProfileIndex, ProfileSettingsPatch},
    };
    use std::fs;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_rustls::TlsAcceptor;

    fn make_test_yaml(node_names: &[&str]) -> String {
        let mut yaml = String::from(
            "mixed-port: 0\nallow-lan: false\nmode: rule\ndns:\n  enable: false\nproxies:\n",
        );
        for (i, name) in node_names.iter().enumerate() {
            yaml.push_str(&format!(
                "  - name: {name}\n    type: socks5\n    server: 127.0.0.1\n    port: {}\n",
                11080 + i
            ));
        }
        yaml.push_str("proxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n");
        for name in node_names {
            yaml.push_str(&format!("      - {name}\n"));
        }
        yaml.push_str(
            "      - DIRECT\nrules:\n  - DOMAIN-SUFFIX,example.com,PROXY\n  - MATCH,DIRECT\n",
        );
        yaml
    }

    async fn spawn_tls_sub_server(
        body_slot: Arc<parking_lot::RwLock<String>>,
    ) -> (std::net::SocketAddr, CertificateDer<'static>) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (server_tls_cfg, ca_der) =
            generate_self_signed_server_config(&["localhost".into(), "127.0.0.1".into()], &[])
                .unwrap();
        let acceptor = TlsAcceptor::from(server_tls_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acc = acceptor.clone();
                let body = body_slot.read().clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let mut req_buf = [0u8; 2048];
                    let _ = tls.read(&mut req_buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/yaml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        (addr, ca_der)
    }

    #[tokio::test]
    async fn two_phase_refresh_leaves_disk_and_index_untouched_on_activation_failure_and_preserves_last_error_and_concurrent_edits()
     {
        let dir = std::env::temp_dir().join(format!("rc-2pc-refresh-{}", Uuid::new_v4().simple()));
        let v1_yaml = make_test_yaml(&["HK-1", "SG-1"]);
        let v2_yaml = make_test_yaml(&["HK-1", "SG-1", "JP-1"]);
        let body_slot = Arc::new(parking_lot::RwLock::new(v1_yaml.clone()));
        let (addr, ca_der) = spawn_tls_sub_server(Arc::clone(&body_slot)).await;

        let mgr = ProfileManager::open_or_init_with_ca(&dir, vec![ca_der]).unwrap();
        let sub_url = format!(
            "https://localhost:{}/sub?token=super-secret-sub",
            addr.port()
        );

        // Create initial subscription profile (Profile 1, active) and secondary profile (Profile 2)
        let (meta1, active_cfg) = mgr
            .create_profile(CreateProfileSpec {
                name: "Prod Sub".into(),
                yaml: None,
                uris: None,
                subscription_url: Some(sub_url),
                auto_update_interval_secs: Some(3600),
                activate: true,
                strict_compat: false,
            })
            .await
            .unwrap();
        let active_cfg = active_cfg.unwrap();
        let (meta2, _) = mgr
            .create_profile(CreateProfileSpec {
                name: "Other Local".into(),
                yaml: Some(make_test_yaml(&["Local-1"])),
                uris: None,
                subscription_url: None,
                auto_update_interval_secs: None,
                activate: false,
                strict_compat: false,
            })
            .await
            .unwrap();

        let disk_yaml_before = fs::read_to_string(mgr.profile_yaml_path(&meta1.id)).unwrap();
        let index_before = fs::read_to_string(dir.join("profiles").join(INDEX_FILE)).unwrap();

        // 1. Phase 1 (`prepare_refresh_subscription`) must perform ZERO disk writes & ZERO index mutations.
        *body_slot.write() = v2_yaml.clone();
        let prepared = mgr
            .prepare_refresh_subscription(&meta1.id, false, Some(&dir), None)
            .await
            .expect("prepare_refresh_subscription succeeds in memory");
        assert_eq!(prepared.proxy_count, 3);
        assert_eq!(
            fs::read_to_string(mgr.profile_yaml_path(&meta1.id)).unwrap(),
            disk_yaml_before,
            "prepare_refresh_subscription must NOT touch <id>.yaml on disk"
        );
        assert_eq!(
            fs::read_to_string(dir.join("profiles").join(INDEX_FILE)).unwrap(),
            index_before,
            "prepare_refresh_subscription must NOT mutate profiles_index.json"
        );

        // 2. Concurrent profile edit before commit must survive `commit_prepared_refresh`!
        mgr.update_profile_settings(
            &meta1.id,
            ProfileSettingsPatch {
                name: Some("Prod Sub Renamed".into()),
                auto_update_interval_secs: Some(Some(7200)),
            },
        )
        .unwrap();
        mgr.update_profile_settings(
            &meta2.id,
            ProfileSettingsPatch {
                name: Some("Other Local Renamed".into()),
                auto_update_interval_secs: None,
            },
        )
        .unwrap();

        // 3. Failed live activation in `refresh_profile_transactional` must:
        //    - NEVER overwrite `<id>.yaml` on disk,
        //    - preserve concurrent edits (renamed profiles),
        //    - record `p.last_error` cleanly on the profile!
        let mut eng_cfg = active_cfg;
        eng_cfg.mixed_port = 0;
        eng_cfg.dns.enable = false;
        let engine = ProxyEngine::start_with_state_dir(eng_cfg, dir.clone())
            .await
            .expect("start engine");
        engine.attach_profile_manager(Arc::clone(&mgr));
        // Shut down engine so Phase 2 live activation deterministically fails.
        engine.shutdown_async().await;

        let err = refresh_profile_transactional(&engine, &mgr, &meta1.id, false)
            .await
            .expect_err("refresh must fail when live activation fails");
        assert!(
            err.to_string().contains("shutting down"),
            "unexpected error: {err}"
        );

        // Disk YAML must remain untouched (still 2-node v1, NEVER 3-node v2!)
        assert_eq!(
            fs::read_to_string(mgr.profile_yaml_path(&meta1.id)).unwrap(),
            disk_yaml_before,
            "failed live activation must leave <id>.yaml untouched on disk"
        );
        let snap = mgr.snapshot();
        let p1 = snap.profiles.iter().find(|p| p.id == meta1.id).unwrap();
        let p2 = snap.profiles.iter().find(|p| p.id == meta2.id).unwrap();
        assert_eq!(
            p1.proxy_count, 2,
            "proxy_count must remain 2 on failed activation"
        );
        assert_eq!(
            p1.name, "Prod Sub Renamed",
            "concurrent rename on p1 must be preserved"
        );
        assert_eq!(p1.auto_update_interval_secs, Some(7200));
        assert_eq!(
            p2.name, "Other Local Renamed",
            "concurrent rename on p2 must be preserved"
        );
        assert!(
            p1.last_error
                .as_deref()
                .is_some_and(|e| e.contains("shutting down")),
            "p.last_error must be recorded and NOT erased on activation failure: {:?}",
            p1.last_error
        );

        // 4. Strict compat rejection during refresh leaves disk untouched and records `last_error`!
        let incompat_yaml = format!(
            "{}\n  - name: Bad-SSR\n    type: ssr\n    server: bad.example.com\n    port: 8388\n    password: sec\n",
            v1_yaml.split("\nproxy-groups:").next().unwrap()
        ) + "\nproxy-groups:"
            + v1_yaml.split("\nproxy-groups:").nth(1).unwrap();
        *body_slot.write() = incompat_yaml;
        let strict_err = refresh_profile_transactional(&engine, &mgr, &meta1.id, true)
            .await
            .expect_err("strict_compat=true must reject unsupported ssr proxy during refresh");
        assert!(
            strict_err
                .to_string()
                .contains("Strict compatibility mode rejected"),
            "unexpected strict err: {strict_err}"
        );
        assert_eq!(
            fs::read_to_string(mgr.profile_yaml_path(&meta1.id)).unwrap(),
            disk_yaml_before
        );
        let p1_after_strict = mgr
            .snapshot()
            .profiles
            .into_iter()
            .find(|p| p.id == meta1.id)
            .unwrap();
        assert!(
            p1_after_strict
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("Strict compatibility mode rejected"))
        );

        // 5. Committing the earlier `prepared` refresh succeeds while preserving concurrent edits!
        let committed = mgr
            .commit_prepared_refresh(prepared)
            .expect("commit_prepared_refresh succeeds");
        assert_eq!(committed.proxy_count, 3);
        assert_eq!(committed.name, "Prod Sub Renamed");
        assert_eq!(committed.auto_update_interval_secs, Some(7200));
        assert!(committed.last_error.is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn yaml_bak_automatically_recovers_corrupt_and_missing_primary_yaml() {
        let dir = std::env::temp_dir().join(format!("rc-bak-recover-{}", Uuid::new_v4().simple()));
        let mgr = ProfileManager::open_or_init(&dir).unwrap();

        let v1_yaml = make_test_yaml(&["Backup-HK-1", "Backup-SG-2"]);
        let v2_yaml = make_test_yaml(&["Latest-JP-1", "Latest-US-2", "Latest-UK-3"]);

        // Create profile with v1, then update to v2 so `<id>.yaml` = v2 and `<id>.yaml.bak` = v1.
        let (meta, _) = mgr
            .create_profile(CreateProfileSpec {
                name: "Bak Test".into(),
                yaml: Some(v1_yaml),
                uris: None,
                subscription_url: None,
                auto_update_interval_secs: None,
                activate: true,
                strict_compat: false,
            })
            .await
            .unwrap();
        let v2_cfg = ClashConfig::from_yaml_str(&v2_yaml).unwrap();
        mgr.persist_profile_yaml(&meta.id, &v2_cfg, None, None)
            .unwrap();

        let primary_path = mgr.profile_yaml_path(&meta.id);
        let bak_path = primary_path.with_extension("yaml.bak");
        assert!(primary_path.exists());
        assert!(bak_path.exists(), ".yaml.bak must exist after second write");

        // Case 1: Corrupt primary `<id>.yaml` -> `load_active_config` / `read_profile_yaml` recovers v1 from `.bak`!
        fs::write(&primary_path, ":::corrupted{{{yaml\0broken").unwrap();
        let (_, recovered_cfg, was_recovered) = mgr
            .read_profile_yaml(&meta.id)
            .expect("must recover corrupt primary YAML from .yaml.bak");
        assert!(was_recovered);
        let recovered_names: Vec<&str> = recovered_cfg.proxies.iter().map(|p| p.name()).collect();
        assert_eq!(recovered_names, vec!["Backup-HK-1", "Backup-SG-2"]);

        // Primary file must now be self-healed AND `.yaml.bak` must STILL be intact (never overwritten with corrupt bytes)!
        let (reloaded_active, _) = mgr
            .load_active_config()
            .expect("healed primary loads cleanly");
        assert_eq!(reloaded_active.proxies.len(), 2);
        assert!(
            ClashConfig::from_file(&bak_path).is_ok(),
            ".yaml.bak must remain valid after self-heal"
        );

        // Case 2: Delete primary `<id>.yaml` completely while `.yaml.bak` exists -> recovers v1 (does NOT reset to empty starter)!
        fs::remove_file(&primary_path).unwrap();
        assert!(!primary_path.exists());
        let (recovered_missing, _) = mgr
            .load_active_config()
            .expect("must recover missing primary YAML from .yaml.bak");
        assert_eq!(recovered_missing.proxies.len(), 2);
        assert_eq!(recovered_missing.proxies[0].name(), "Backup-HK-1");
        assert!(
            primary_path.exists(),
            "missing primary file must be self-healed on disk"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_profile_config_with_context_and_legacy_index_backward_compat() {
        // 1. Invalid MixedInboundPolicy authentication must be rejected by context validation.
        let mut bad_auth_cfg = ClashConfig::from_yaml_str(&make_test_yaml(&["Node-1"])).unwrap();
        bad_auth_cfg.authentication = vec!["invalid-entry-without-colon".to_string()];
        assert!(
            validate_profile_config_with_context(&bad_auth_cfg, &[], None, None).is_err(),
            "validate_profile_config_with_context must reject invalid mixed authentication entries"
        );

        // 2. Non-existent explicit mmdb_path must be rejected by context validation.
        let ok_cfg = ClashConfig::from_yaml_str(&make_test_yaml(&["Node-1"])).unwrap();
        let missing_mmdb = std::env::temp_dir().join("does-not-exist-country-rc.mmdb");
        assert!(
            validate_profile_config_with_context(&ok_cfg, &[], None, Some(&missing_mmdb)).is_err(),
            "validate_profile_config_with_context must reject missing explicit mmdb_path"
        );

        // 3. Valid config passes context validation cleanly.
        let (pc, rc) = validate_profile_config_with_context(&ok_cfg, &[], None, None).unwrap();
        assert_eq!(pc, 1);
        assert_eq!(rc, 2);

        // 4. Legacy `profiles_index.json` without the new compatibility counter fields deserializes cleanly!
        let legacy_json = r#"{
            "active_profile_id": "starter-default",
            "onboarding_completed": true,
            "selection_defaults_v2": true,
            "profiles": [
                {
                    "id": "starter-default",
                    "name": "Legacy Profile",
                    "kind": "subscription",
                    "subscription_url_redacted": "https://sub.example.com/***REDACTED***",
                    "auto_update_interval_secs": 3600,
                    "last_updated_ms": 1700000000000,
                    "last_error": null,
                    "userinfo": null,
                    "proxy_count": 3,
                    "rule_count": 10,
                    "last_skipped_count": 1,
                    "last_filtered_rule_count": 2
                }
            ]
        }"#;
        let idx: ProfileIndex = serde_json::from_str(legacy_json)
            .expect("legacy profiles_index.json must deserialize cleanly");
        assert_eq!(idx.profiles.len(), 1);
        assert_eq!(idx.profiles[0].last_skipped_count, 1);
        assert_eq!(idx.profiles[0].last_filtered_rule_count, 2);
        assert_eq!(idx.profiles[0].last_emptied_group_count, 0);
        assert_eq!(idx.profiles[0].last_pruned_provider_count, 0);
        assert_eq!(idx.profiles[0].last_rewritten_rule_count, 0);
        assert_eq!(idx.profiles[0].last_downgraded_group_count, 0);
        assert!(idx.profiles[0].match_only_fallback_target.is_none());
    }
}
