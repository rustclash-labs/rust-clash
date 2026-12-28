use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::Path,
};

use serde::{Deserialize, Serialize};

use super::{
    ClashConfig, ProxyGroupConfig, ProxyNodeConfig, RunMode, YamlMap, YamlValue, coerce_yaml_bool,
    coerce_yaml_string, coerce_yaml_u64, normalize_clash_yaml_root_mapping,
    parse_yaml_value_with_merges, sanitize_yaml_string_seq, strip_null_entries, uri,
    validate_single_proxy_node, yaml_key,
};
use crate::{
    error::{ProxyError, Result},
    router::rules::CompiledRule,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedProxyEntry {
    pub name: String,
    pub protocol: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrunedRuleProvider {
    pub name: String,
    pub provider_type: String,
    pub format: String,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EmptiedGroupReason {
    SkippedNodes,
    EmptyFilter,
    CycleBreak,
    DanglingReferences,
}

impl EmptiedGroupReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SkippedNodes => "skipped-nodes",
            Self::EmptyFilter => "empty-filter",
            Self::CycleBreak => "cycle-break",
            Self::DanglingReferences => "dangling-references",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmptiedGroupEntry {
    pub name: String,
    pub reason: EmptiedGroupReason,
    pub fallback: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewrittenRuleEntry {
    pub original_rule: String,
    pub original_target: String,
    pub rewritten_target: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DowngradedGroupEntry {
    pub name: String,
    pub original_type: String,
    pub mapped_type: String,
    pub reason: String,
}

impl DowngradedGroupEntry {
    /// Returns `true` when this downgrade represents a lossy/unsupported group type that must fail
    /// under `strict_compat == true` (such as multi-hop `relay` losing chaining semantics or any
    /// unknown/missing group type). Mihomo's `smart` group maps onto latency-based `url-test` and
    /// is recorded for visibility without tripping strict compatibility by itself.
    pub fn is_strict_violation(&self) -> bool {
        let norm: String = self
            .original_type
            .trim()
            .chars()
            .filter(|c| *c != '-' && *c != '_')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        norm != "smart"
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSanitizationReport {
    pub input_rule_count: usize,
    pub kept_rule_count: usize,
    pub filtered_rule_count: usize,
    #[serde(default)]
    pub synthesized_match_fallback: bool,
    pub match_only_fallback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_fallback_target: Option<String>,
}

impl RuleSanitizationReport {
    pub fn warning_summary(&self, mode: RunMode) -> Option<String> {
        let mode_label = match mode {
            RunMode::Rule => "rule",
            RunMode::Global => "global",
            RunMode::Direct => "direct",
        };
        if self.match_only_fallback
            && let Some(target) = self.match_fallback_target.as_deref()
        {
            if self.filtered_rule_count > 0 {
                let origin = if self.synthesized_match_fallback {
                    " (auto-generated fallback)"
                } else {
                    ""
                };
                return Some(format!(
                    "Filtered {} unsupported/invalid rule(s) (of {}); only 'MATCH,{target}' remains{origin} — in '{mode_label}' mode all traffic routes via '{target}'",
                    self.filtered_rule_count, self.input_rule_count
                ));
            }
            if self.synthesized_match_fallback {
                return Some(format!(
                    "Profile contained no valid routing rules; synthesized fallback 'MATCH,{target}' — in '{mode_label}' mode all traffic routes via '{target}'"
                ));
            }
            if mode == RunMode::Rule && !target.eq_ignore_ascii_case("DIRECT") {
                return Some(format!(
                    "Profile in 'rule' mode contains only fallback rule 'MATCH,{target}'; all traffic routes via '{target}' without split-tunneling"
                ));
            }
        }
        if self.filtered_rule_count > 0 {
            return Some(format!(
                "Filtered {} unsupported/invalid rule(s) during import ({} of {} rule(s) kept)",
                self.filtered_rule_count, self.kept_rule_count, self.input_rule_count
            ));
        }
        None
    }
}

/// Unified compatibility & sanitization report produced during subscription/YAML import & refresh.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityReport {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_proxies: Vec<SkippedProxyEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pruned_rule_providers: Vec<PrunedRuleProvider>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emptied_groups: Vec<EmptiedGroupEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewritten_rules: Vec<RewrittenRuleEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub downgraded_groups: Vec<DowngradedGroupEntry>,
    #[serde(default)]
    pub input_rule_count: usize,
    #[serde(default)]
    pub kept_rule_count: usize,
    #[serde(default)]
    pub filtered_rule_count: usize,
    #[serde(default)]
    pub synthesized_match_fallback: bool,
    #[serde(default)]
    pub match_only_fallback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_only_fallback_target: Option<String>,
}

impl CompatibilityReport {
    pub fn from_skipped_proxies(skipped_proxies: Vec<SkippedProxyEntry>) -> Self {
        Self {
            skipped_proxies,
            ..Self::default()
        }
    }

    pub fn rule_sanitization_report(&self) -> RuleSanitizationReport {
        RuleSanitizationReport {
            input_rule_count: self.input_rule_count,
            kept_rule_count: self.kept_rule_count,
            filtered_rule_count: self.filtered_rule_count,
            synthesized_match_fallback: self.synthesized_match_fallback,
            match_only_fallback: self.match_only_fallback,
            match_fallback_target: self.match_only_fallback_target.clone(),
        }
    }

    pub fn has_issues(&self) -> bool {
        !self.skipped_proxies.is_empty()
            || !self.pruned_rule_providers.is_empty()
            || !self.emptied_groups.is_empty()
            || !self.rewritten_rules.is_empty()
            || !self.downgraded_groups.is_empty()
            || self.filtered_rule_count > 0
            || self.match_only_fallback
            || self.match_only_fallback_target.is_some()
    }

    pub fn has_strict_violations(&self) -> bool {
        !self.skipped_proxies.is_empty()
            || !self.pruned_rule_providers.is_empty()
            || !self.emptied_groups.is_empty()
            || !self.rewritten_rules.is_empty()
            || self.filtered_rule_count > 0
            || self
                .downgraded_groups
                .iter()
                .any(DowngradedGroupEntry::is_strict_violation)
    }

    /// Enforces Opt-in Strict Compatibility Mode (`strict_compat == true`).
    ///
    /// Rejects the import/refresh with a clear, redacted, actionable error if ANY unsupported
    /// proxy/transport, pruned `rule-provider` (`mrs`/`file`/invalid), unsupported rule, emptied
    /// group, rewritten rule target, or `relay`/unknown group downgrade occurred.
    pub fn check_strict(&self) -> Result<()> {
        if !self.has_strict_violations() {
            return Ok(());
        }
        let mut parts: Vec<String> = Vec::new();
        if !self.skipped_proxies.is_empty() {
            let sample: Vec<String> = self
                .skipped_proxies
                .iter()
                .take(3)
                .map(|s| format!("{} ({})", s.name, s.protocol))
                .collect();
            parts.push(format!(
                "{} unsupported proxy node(s): [{}]",
                self.skipped_proxies.len(),
                sample.join(", ")
            ));
        }
        if !self.pruned_rule_providers.is_empty() {
            let sample: Vec<String> = self
                .pruned_rule_providers
                .iter()
                .take(3)
                .map(|p| format!("{} (type={}, format={})", p.name, p.provider_type, p.format))
                .collect();
            parts.push(format!(
                "{} unsupported/pruned rule-provider(s): [{}]",
                self.pruned_rule_providers.len(),
                sample.join(", ")
            ));
        }
        if self.filtered_rule_count > 0 {
            parts.push(format!(
                "{} unsupported/invalid rule(s) filtered",
                self.filtered_rule_count
            ));
        }
        if !self.emptied_groups.is_empty() {
            let sample: Vec<String> = self
                .emptied_groups
                .iter()
                .take(3)
                .map(|g| format!("{} ({})", g.name, g.reason.as_str()))
                .collect();
            parts.push(format!(
                "{} emptied proxy-group(s): [{}]",
                self.emptied_groups.len(),
                sample.join(", ")
            ));
        }
        if !self.rewritten_rules.is_empty() {
            let sample: Vec<String> = self
                .rewritten_rules
                .iter()
                .take(3)
                .map(|r| format!("{} -> {}", r.original_target, r.rewritten_target))
                .collect();
            parts.push(format!(
                "{} rewritten rule target(s): [{}]",
                self.rewritten_rules.len(),
                sample.join(", ")
            ));
        }
        let strict_downgrades: Vec<&DowngradedGroupEntry> = self
            .downgraded_groups
            .iter()
            .filter(|d| d.is_strict_violation())
            .collect();
        if !strict_downgrades.is_empty() {
            let sample: Vec<String> = strict_downgrades
                .iter()
                .take(3)
                .map(|d| format!("{} ({} -> {})", d.name, d.original_type, d.mapped_type))
                .collect();
            parts.push(format!(
                "{} downgraded proxy-group(s): [{}]",
                strict_downgrades.len(),
                sample.join(", ")
            ));
        }
        Err(ProxyError::Config(uri::redact_sensitive_text(&format!(
            "Strict compatibility mode rejected profile: {} (disable strict-compat to allow safe fail-closed sanitization)",
            parts.join("; ")
        ))))
    }

    pub fn warning_summary(&self, mode: RunMode) -> Option<String> {
        let mut items: Vec<String> = Vec::new();
        if !self.skipped_proxies.is_empty() {
            items.push(format!(
                "{} unsupported proxy(ies) skipped",
                self.skipped_proxies.len()
            ));
        }
        if !self.emptied_groups.is_empty() {
            items.push(format!(
                "{} emptied group(s) fail-closed to REJECT/DIRECT",
                self.emptied_groups.len()
            ));
        }
        if !self.rewritten_rules.is_empty() {
            items.push(format!(
                "{} rule target(s) rewritten",
                self.rewritten_rules.len()
            ));
        }
        if !self.pruned_rule_providers.is_empty() {
            items.push(format!(
                "{} rule-provider(s) pruned",
                self.pruned_rule_providers.len()
            ));
        }
        if !self.downgraded_groups.is_empty() {
            items.push(format!(
                "{} group type(s) downgraded",
                self.downgraded_groups.len()
            ));
        }
        if let Some(rule_warn) = self.rule_sanitization_report().warning_summary(mode) {
            items.push(rule_warn);
        }
        if items.is_empty() {
            None
        } else {
            Some(items.join("; "))
        }
    }
}

/// If `cfg.rules` effectively starts with a catch-all `MATCH` rule (meaning zero split-tunneling
/// rules precede `MATCH`), returns `Some(target)` of that `MATCH` rule.
pub fn effective_match_only_target(cfg: &ClashConfig) -> Option<String> {
    for line in &cfg.rules {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let compiled = CompiledRule::parse_with_context(trimmed, None, None).ok()?;
        return if matches!(compiled.matcher, crate::router::rules::RuleMatcher::Match) {
            Some(compiled.target)
        } else {
            None
        };
    }
    None
}

pub(crate) fn sanitize_loopback_external_controller(raw: &str, mixed_port: u16) -> String {
    let trimmed = raw.trim();
    let parsed_port = trimmed
        .parse::<SocketAddr>()
        .ok()
        .map(|sa| sa.port())
        .or_else(|| {
            trimmed
                .rsplit_once(':')
                .and_then(|(_, p)| p.trim().parse::<u16>().ok())
        })
        .filter(|p| *p > 0);
    let mut port = parsed_port.unwrap_or(9090);
    if mixed_port > 0 && port == mixed_port {
        port = if mixed_port == 9090 { 9091 } else { 9090 };
    }
    format!("127.0.0.1:{port}")
}

#[derive(Default)]
pub(super) struct GroupExpansionNotes {
    pub downgraded_groups: Vec<DowngradedGroupEntry>,
    pub raw_explicit_direct_groups: HashSet<String>,
    pub empty_filter_groups: HashSet<String>,
    pub raw_filter_groups: HashSet<String>,
}

/// Fail-closed fallback when a proxy group loses all valid members (due to skipped unsupported
/// nodes, an unmatched `filter` regex, dangling references, or cycle breaking).
///
/// NEVER backfill emptied groups with all `remaining_concrete` nodes: doing so causes silent
/// cross-region leaks (for example, a "US Only" group silently routing through HK/JP nodes).
/// Instead populate `["REJECT"]`, preserving `"DIRECT"` ONLY when the original raw group
/// explicitly listed `"DIRECT"`.
fn apply_emptied_group_fallback(
    group: &mut ProxyGroupConfig,
    raw_had_explicit_direct: bool,
) -> &'static str {
    let fallback = if raw_had_explicit_direct {
        "DIRECT"
    } else {
        "REJECT"
    };
    group.proxies.push(fallback.to_string());
    fallback
}

pub(super) fn expand_proxy_groups_yaml(
    map: &mut YamlMap,
    lenient_subscription: bool,
) -> GroupExpansionNotes {
    let mut notes = GroupExpansionNotes::default();
    let concrete_nodes: Vec<(String, String)> = map
        .get("proxies")
        .and_then(YamlValue::as_array)
        .map(|seq| {
            seq.iter()
                .filter_map(|v| v.as_object())
                .filter_map(|m| {
                    let name = yaml_str_field(m, "name")?.trim();
                    if name.is_empty() {
                        return None;
                    }
                    let proto = yaml_str_field(m, "type")
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    Some((name.to_owned(), proto))
                })
                .collect()
        })
        .unwrap_or_default();

    let Some(YamlValue::Array(gseq)) = map.get_mut("proxy-groups") else {
        return notes;
    };
    gseq.retain(|g| !g.is_null());

    for gval in gseq.iter_mut() {
        let YamlValue::Object(gmap) = gval else {
            continue;
        };
        strip_null_entries(gmap);
        for str_k in [
            "name",
            "type",
            "url",
            "strategy",
            "filter",
            "exclude-filter",
            "exclude-type",
        ] {
            if let Some(v) = gmap.get_mut(str_k) {
                coerce_yaml_string(v);
            }
        }
        let group_name = yaml_str_field(gmap, "name")
            .map(str::trim)
            .unwrap_or("")
            .to_string();

        let raw_gtype = yaml_str_field(gmap, "type").map(str::trim).unwrap_or("");
        let norm_gtype: String = raw_gtype
            .chars()
            .filter(|c| *c != '-' && *c != '_')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if !group_name.is_empty() {
            match norm_gtype.as_str() {
                "select" | "selector" | "urltest" | "fallback" | "loadbalance" => {}
                "relay" => {
                    notes.downgraded_groups.push(DowngradedGroupEntry {
                        name: group_name.clone(),
                        original_type: raw_gtype.to_string(),
                        mapped_type: "select".to_string(),
                        reason: "multi-hop 'relay' proxy chaining is not supported; downgraded to 'select' (single-hop selection)".to_string(),
                    });
                }
                "smart" => {
                    notes.downgraded_groups.push(DowngradedGroupEntry {
                        name: group_name.clone(),
                        original_type: raw_gtype.to_string(),
                        mapped_type: "url-test".to_string(),
                        reason: "Mihomo 'smart' adaptive group is not natively supported; mapped to 'url-test'".to_string(),
                    });
                }
                _ if lenient_subscription => {
                    let orig = if raw_gtype.is_empty() {
                        "missing".to_string()
                    } else {
                        raw_gtype.to_string()
                    };
                    notes.downgraded_groups.push(DowngradedGroupEntry {
                        name: group_name.clone(),
                        original_type: orig.clone(),
                        mapped_type: "select".to_string(),
                        reason: format!("unknown proxy-group type '{orig}' downgraded to 'select'"),
                    });
                }
                _ => {}
            }
        }
        if lenient_subscription {
            let valid_gtype = matches!(
                norm_gtype.as_str(),
                "select" | "selector" | "relay" | "urltest" | "smart" | "fallback" | "loadbalance"
            );
            if !valid_gtype {
                gmap.insert(yaml_key("type"), YamlValue::String("select".into()));
            }
        }
        for num_k in ["interval", "tolerance"] {
            if let Some(v) = gmap.get_mut(num_k) {
                coerce_yaml_u64(v);
                if lenient_subscription && v.as_u64().is_none() {
                    gmap.remove(num_k);
                }
            }
        }
        for inc_k in [
            "include-all",
            "include-all-proxies",
            "include-all-providers",
        ] {
            if let Some(v) = gmap.get_mut(inc_k) {
                coerce_yaml_bool(v);
            }
        }
        let include_all = gmap
            .get("include-all")
            .and_then(YamlValue::as_bool)
            .unwrap_or(false)
            || gmap
                .get("include-all-proxies")
                .and_then(YamlValue::as_bool)
                .unwrap_or(false)
            || gmap
                .get("include-all-providers")
                .and_then(YamlValue::as_bool)
                .unwrap_or(false);

        let filter_re = yaml_str_field(gmap, "filter")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|pat| regex::Regex::new(pat).ok());
        let exclude_re = yaml_str_field(gmap, "exclude-filter")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|pat| regex::Regex::new(pat).ok());
        let exclude_types: HashSet<String> = yaml_str_field(gmap, "exclude-type")
            .map(|s| {
                s.split('|')
                    .map(|p| p.trim().to_ascii_lowercase())
                    .filter(|p| !p.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        if let Some(p_val) = gmap.get_mut("proxies") {
            sanitize_yaml_string_seq(p_val);
        }
        if let Some(YamlValue::Array(pseq)) = gmap.get_mut("proxies") {
            let had_explicit_direct = pseq.iter().any(|elem| {
                elem.as_str()
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case("DIRECT"))
            });
            if had_explicit_direct && !group_name.is_empty() {
                notes.raw_explicit_direct_groups.insert(group_name.clone());
            }
            for elem in pseq.iter_mut() {
                if let YamlValue::String(s) = elem {
                    let t = s.trim();
                    if t.eq_ignore_ascii_case("DIRECT") || t.eq_ignore_ascii_case("COMPATIBLE") {
                        *s = "DIRECT".to_string();
                    } else if t.eq_ignore_ascii_case("REJECT")
                        || t.eq_ignore_ascii_case("REJECT-DROP")
                        || t.eq_ignore_ascii_case("REJECT-TINYGIF")
                    {
                        *s = "REJECT".to_string();
                    }
                }
            }
        }

        let has_explicit_proxies = gmap
            .get("proxies")
            .and_then(YamlValue::as_array)
            .is_some_and(|s| !s.is_empty());
        let has_use = gmap
            .get("use")
            .and_then(YamlValue::as_array)
            .is_some_and(|s| !s.is_empty());
        let uses_filter_or_expand = include_all
            || filter_re.is_some()
            || exclude_re.is_some()
            || !exclude_types.is_empty()
            || has_use;
        if uses_filter_or_expand && !group_name.is_empty() {
            notes.raw_filter_groups.insert(group_name.clone());
        }
        let should_expand = include_all
            || (lenient_subscription
                && !has_explicit_proxies
                && (filter_re.is_some()
                    || exclude_re.is_some()
                    || !exclude_types.is_empty()
                    || has_use));

        if should_expand {
            let mut list = match gmap.remove("proxies") {
                Some(YamlValue::Array(seq)) => seq,
                _ => Vec::new(),
            };
            let mut existing: HashSet<String> = list
                .iter()
                .filter_map(YamlValue::as_str)
                .map(ToOwned::to_owned)
                .collect();
            for (cname, cproto) in &concrete_nodes {
                if !exclude_types.is_empty() && exclude_types.contains(cproto) {
                    continue;
                }
                if let Some(ref re) = filter_re
                    && !re.is_match(cname)
                {
                    continue;
                }
                if let Some(ref ex) = exclude_re
                    && ex.is_match(cname)
                {
                    continue;
                }
                if existing.insert(cname.clone()) {
                    list.push(YamlValue::String(cname.clone()));
                }
            }
            if list.is_empty() && !group_name.is_empty() {
                notes.empty_filter_groups.insert(group_name);
            }
            gmap.insert(yaml_key("proxies"), YamlValue::Array(list));
        }
    }

    notes
}

fn break_subscription_group_cycles(
    groups: &mut [ProxyGroupConfig],
    raw_explicit_direct_groups: &HashSet<String>,
    emptied_groups: &mut Vec<EmptiedGroupEntry>,
) {
    let idx_by_name: HashMap<String, usize> = groups
        .iter()
        .enumerate()
        .map(|(i, g)| (g.name.clone(), i))
        .collect();
    let mut color: Vec<u8> = vec![0; groups.len()];

    fn dfs_prune(
        u: usize,
        groups: &mut [ProxyGroupConfig],
        idx_by_name: &HashMap<String, usize>,
        color: &mut [u8],
    ) {
        color[u] = 1;
        let mut i = 0usize;
        while i < groups[u].proxies.len() {
            let member = groups[u].proxies[i].clone();
            if let Some(&v) = idx_by_name.get(&member) {
                if color[v] == 1 {
                    // Back-edge creating a cycle: prune this edge
                    groups[u].proxies.remove(i);
                    continue;
                } else if color[v] == 0 {
                    dfs_prune(v, groups, idx_by_name, color);
                }
            }
            i += 1;
        }
        color[u] = 2;
    }

    for start in 0..groups.len() {
        if color[start] == 0 {
            dfs_prune(start, groups, &idx_by_name, &mut color);
        }
    }

    for g in groups.iter_mut() {
        if g.proxies.is_empty() {
            let raw_direct = raw_explicit_direct_groups.contains(&g.name);
            let fallback = apply_emptied_group_fallback(g, raw_direct);
            emptied_groups.push(EmptiedGroupEntry {
                name: g.name.clone(),
                reason: EmptiedGroupReason::CycleBreak,
                fallback: fallback.to_string(),
                detail: format!(
                    "breaking cyclic proxy-group reference left '{}' empty; populated with {} (fail-closed)",
                    g.name, fallback
                ),
            });
        }
    }
}

pub(super) fn sanitize_subscription_groups_and_rules(
    cfg: &mut ClashConfig,
    skipped_names: &HashSet<String>,
    skipped_proxies: Vec<SkippedProxyEntry>,
    expansion_notes: GroupExpansionNotes,
    mut pruned_rule_providers: Vec<PrunedRuleProvider>,
    non_string_yaml_rules: usize,
) -> CompatibilityReport {
    // Neutralize dangerous listener, authentication, secret, host-path probing, and privilege-escalation
    // fields from untrusted remote subscription payloads.
    cfg.secret = None;
    cfg.allow_lan = false;
    cfg.bind_address = "127.0.0.1".to_string();
    cfg.lan_allowed_ips.clear();
    cfg.authentication.clear();
    cfg.tun.enable = false;
    cfg.tun.wintun_path = None;
    cfg.mmdb_path = None;

    if !(576..=65535).contains(&cfg.tun.mtu) {
        cfg.tun.mtu = 1500;
    }
    cfg.external_controller =
        sanitize_loopback_external_controller(&cfg.external_controller, cfg.mixed_port);

    // 0. Uniquify duplicate or reserved node names in `proxies` and deduplicate colliding `proxy-groups`
    let mut used_names: HashSet<String> = [
        "DIRECT".to_string(),
        "REJECT".to_string(),
        "GLOBAL".to_string(),
    ]
    .into_iter()
    .collect();
    let mut duplicate_aliases: HashMap<String, Vec<String>> = HashMap::new();
    for proxy in &mut cfg.proxies {
        let orig = proxy.name().trim().to_string();
        let base = if orig.is_empty() {
            "Node".to_string()
        } else {
            orig.clone()
        };
        if used_names.insert(base.clone())
            && !matches!(
                base.to_ascii_uppercase().as_str(),
                "DIRECT" | "REJECT" | "GLOBAL"
            )
        {
            if proxy.name() != base {
                proxy.set_name(base);
            }
        } else {
            let mut suffix = 2usize;
            let unique = loop {
                let candidate = format!("{base}-{suffix}");
                if used_names.insert(candidate.clone()) {
                    break candidate;
                }
                suffix += 1;
            };
            proxy.set_name(unique.clone());
            if !orig.is_empty() {
                duplicate_aliases.entry(orig).or_default().push(unique);
            }
        }
    }

    cfg.proxy_groups.retain_mut(|g| {
        let clean = g.name.trim().to_string();
        if clean.is_empty()
            || matches!(
                clean.to_ascii_uppercase().as_str(),
                "DIRECT" | "REJECT" | "GLOBAL"
            )
            || !used_names.insert(clean.clone())
        {
            return false;
        }
        g.name = clean;
        if !duplicate_aliases.is_empty() {
            let mut expanded = Vec::with_capacity(g.proxies.len());
            let mut seen_members = HashSet::new();
            for m in &g.proxies {
                if seen_members.insert(m.clone()) {
                    expanded.push(m.clone());
                }
                if let Some(extras) = duplicate_aliases.get(m) {
                    for extra in extras {
                        if seen_members.insert(extra.clone()) {
                            expanded.push(extra.clone());
                        }
                    }
                }
            }
            g.proxies = expanded;
        }
        true
    });

    // 1. Prune unsupported, local-filesystem (`file`), binary (`mrs`), or broken rule-providers,
    // recording every pruned provider explicitly for CompatibilityReport & strict-compat checks.
    // Also strip custom `path` on `http` providers so remote subscriptions always cache inside `<state_dir>/rulesets/`.
    let mut kept_providers = HashMap::with_capacity(cfg.rule_providers.len());
    for (pname, mut pcfg) in std::mem::take(&mut cfg.rule_providers) {
        let pt = pcfg.provider_type.trim().to_ascii_lowercase();
        let beh = pcfg.behavior.trim().to_ascii_lowercase();
        let fmt = pcfg.format.trim().to_ascii_lowercase();

        let prune_reason: Option<String> = if pname.trim().is_empty() {
            Some("rule-provider name is empty".to_string())
        } else if fmt == "mrs" {
            Some("binary Mihomo 'mrs' rule-provider format is not supported".to_string())
        } else if !matches!(pt.as_str(), "inline" | "file" | "http") {
            Some(format!("unsupported rule-provider type '{pt}'"))
        } else if !matches!(beh.as_str(), "domain" | "ipcidr" | "classical") {
            Some(format!("unsupported rule-provider behavior '{beh}'"))
        } else {
            match pt.as_str() {
                "file" => Some(
                    "local filesystem 'file' rule-providers are disallowed in untrusted subscriptions"
                        .to_string(),
                ),
                "http" => {
                    pcfg.path = None;
                    let valid_url = pcfg.url.as_deref().is_some_and(|u| {
                        let ul = u.trim().to_ascii_lowercase();
                        (ul.starts_with("https://") || ul.starts_with("http://"))
                            && url::Url::parse(u.trim()).is_ok()
                    });
                    if valid_url || !pcfg.payload.is_empty() {
                        None
                    } else {
                        Some("http rule-provider has missing or invalid URL".to_string())
                    }
                }
                "inline" => match crate::router::ruleset::RuleSetMatcher::compile(
                    &pname,
                    &beh,
                    &pcfg.payload,
                    None,
                ) {
                    Ok(_) => None,
                    Err(e) => Some(format!(
                        "inline rule-provider failed to compile: {}",
                        uri::redact_sensitive_text(&e.to_string())
                    )),
                },
                _ => Some(format!("unsupported rule-provider type '{pt}'")),
            }
        };

        if let Some(reason) = prune_reason {
            pruned_rule_providers.push(PrunedRuleProvider {
                name: pname,
                provider_type: if pt.is_empty() {
                    "unknown".to_string()
                } else {
                    pt
                },
                format: if fmt.is_empty() {
                    "yaml".to_string()
                } else {
                    fmt
                },
                reason,
            });
        } else {
            kept_providers.insert(pname, pcfg);
        }
    }
    pruned_rule_providers.sort_by(|a, b| a.name.cmp(&b.name));
    cfg.rule_providers = kept_providers;

    let remaining_concrete: Vec<String> =
        cfg.proxies.iter().map(|p| p.name().to_string()).collect();
    let known_group_names: HashSet<String> =
        cfg.proxy_groups.iter().map(|g| g.name.clone()).collect();
    let known_concrete_set: HashSet<String> = remaining_concrete.iter().cloned().collect();

    // 2. Prune skipped or dangling proxy-provider references from proxy-groups and heal empty/cyclic
    // groups fail-closed (`["REJECT"]`, or `["DIRECT"]` ONLY if raw explicitly listed `"DIRECT"`).
    let mut emptied_groups: Vec<EmptiedGroupEntry> = Vec::new();
    for g in &mut cfg.proxy_groups {
        let self_name = g.name.clone();
        let initial_len = g.proxies.len();
        let skipped_member_count = g
            .proxies
            .iter()
            .filter(|m| skipped_names.contains(*m))
            .count();
        g.proxies.retain(|m| {
            m != &self_name
                && !skipped_names.contains(m)
                && (m == "DIRECT"
                    || m == "REJECT"
                    || known_concrete_set.contains(m)
                    || known_group_names.contains(m))
        });
        if g.proxies.is_empty() {
            let raw_direct = expansion_notes.raw_explicit_direct_groups.contains(&g.name);
            let fallback = apply_emptied_group_fallback(g, raw_direct);
            let (reason, detail) = if skipped_member_count > 0 {
                (
                    EmptiedGroupReason::SkippedNodes,
                    format!(
                        "all valid member(s) removed ({skipped_member_count} skipped unsupported proxy node(s)); populated with {fallback} (fail-closed)"
                    ),
                )
            } else if expansion_notes.empty_filter_groups.contains(&g.name)
                || (initial_len == 0 && expansion_notes.raw_filter_groups.contains(&g.name))
            {
                (
                    EmptiedGroupReason::EmptyFilter,
                    format!(
                        "group filter/expansion matched 0 supported proxy nodes; populated with {fallback} (fail-closed)"
                    ),
                )
            } else {
                (
                    EmptiedGroupReason::DanglingReferences,
                    format!(
                        "group had no valid remaining proxy references; populated with {fallback} (fail-closed)"
                    ),
                )
            };
            emptied_groups.push(EmptiedGroupEntry {
                name: g.name.clone(),
                reason,
                fallback: fallback.to_string(),
                detail,
            });
        }
    }
    break_subscription_group_cycles(
        &mut cfg.proxy_groups,
        &expansion_notes.raw_explicit_direct_groups,
        &mut emptied_groups,
    );

    let emptied_group_names: HashSet<&str> =
        emptied_groups.iter().map(|e| e.name.as_str()).collect();
    let fallback_target = cfg
        .proxy_groups
        .iter()
        .find(|g| {
            !emptied_group_names.contains(g.name.as_str())
                && g.proxies.iter().any(|m| m != "DIRECT" && m != "REJECT")
        })
        .map(|g| g.name.clone())
        .or_else(|| remaining_concrete.first().cloned())
        .or_else(|| {
            cfg.proxy_groups
                .iter()
                .find(|g| !emptied_group_names.contains(g.name.as_str()))
                .map(|g| g.name.clone())
        })
        .unwrap_or_else(|| "DIRECT".to_string());

    let mut valid_rule_targets: HashSet<String> = known_concrete_set;
    valid_rule_targets.extend(known_group_names);
    valid_rule_targets.insert("DIRECT".to_string());
    valid_rule_targets.insert("REJECT".to_string());
    valid_rule_targets.insert("GLOBAL".to_string());

    let had_non_empty_rules = cfg
        .rules
        .iter()
        .any(|l| !l.trim().is_empty() && !l.trim().starts_with('#'));

    let dummy_mmdb = if let Some(ref p) = cfg.mmdb_path
        && Path::new(p).is_file()
    {
        let blob = crate::router::mmdb::build_synthetic_country_mmdb(&[]);
        crate::router::mmdb::MmdbReader::from_bytes(blob)
            .ok()
            .map(std::sync::Arc::new)
    } else {
        None
    };

    let mut input_rule_count = non_string_yaml_rules;
    let mut filtered_rule_count = non_string_yaml_rules;
    let mut sanitized_rules = Vec::with_capacity(cfg.rules.len());
    let mut rewritten_rules: Vec<RewrittenRuleEntry> = Vec::new();
    let mut rewritten_match_target: Option<String> = None;

    for line in &cfg.rules {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        input_rule_count += 1;
        let mut rewritten = trimmed.to_string();
        let mut pending_rewrite: Option<(RewrittenRuleEntry, bool)> = None;
        let mut parts: Vec<String> = trimmed.split(',').map(|s| s.trim().to_string()).collect();
        let is_match_rule = !parts.is_empty()
            && (parts[0].eq_ignore_ascii_case("MATCH") || parts[0].eq_ignore_ascii_case("FINAL"));

        if is_match_rule && parts.len() == 2 && skipped_names.contains(&parts[1]) {
            let orig_target = parts[1].clone();
            parts[1] = fallback_target.clone();
            rewritten = parts.join(",");
            pending_rewrite = Some((
                RewrittenRuleEntry {
                    original_rule: trimmed.to_string(),
                    original_target: orig_target.clone(),
                    rewritten_target: fallback_target.clone(),
                    reason: format!(
                        "MATCH rule referenced skipped unsupported proxy '{orig_target}'; redirected to fallback '{fallback_target}'"
                    ),
                },
                true,
            ));
        } else if is_match_rule
            && parts.len() >= 3
            && parts[1].is_empty()
            && skipped_names.contains(&parts[2])
        {
            let orig_target = parts[2].clone();
            parts[2] = fallback_target.clone();
            rewritten = format!("{},{}", parts[0], parts[2]);
            pending_rewrite = Some((
                RewrittenRuleEntry {
                    original_rule: trimmed.to_string(),
                    original_target: orig_target.clone(),
                    rewritten_target: fallback_target.clone(),
                    reason: format!(
                        "MATCH rule referenced skipped unsupported proxy '{orig_target}'; redirected to fallback '{fallback_target}'"
                    ),
                },
                true,
            ));
        } else if !is_match_rule && parts.len() >= 3 && skipped_names.contains(&parts[2]) {
            // Fail-closed: non-MATCH rules targeting a skipped concrete node MUST rewrite to REJECT
            // rather than silently leaking via proxy_groups[0] or DIRECT.
            let orig_target = parts[2].clone();
            parts[2] = "REJECT".to_string();
            rewritten = parts.join(",");
            pending_rewrite = Some((
                RewrittenRuleEntry {
                    original_rule: trimmed.to_string(),
                    original_target: orig_target.clone(),
                    rewritten_target: "REJECT".to_string(),
                    reason: format!(
                        "rule targeted skipped unsupported proxy '{orig_target}'; rewritten to REJECT (fail-closed)"
                    ),
                },
                false,
            ));
        }

        let Ok(compiled) = CompiledRule::parse_with_context(&rewritten, dummy_mmdb.as_ref(), None)
        else {
            filtered_rule_count += 1;
            continue;
        };
        if let crate::router::rules::RuleMatcher::RuleSet {
            ref provider_name, ..
        } = compiled.matcher
            && !cfg.rule_providers.contains_key(provider_name)
        {
            filtered_rule_count += 1;
            continue;
        }
        if !valid_rule_targets.contains(compiled.target.as_str()) {
            if matches!(compiled.matcher, crate::router::rules::RuleMatcher::Match) {
                let orig_target = compiled.target.clone();
                sanitized_rules.push(format!("MATCH,{fallback_target}"));
                rewritten_match_target = Some(fallback_target.clone());
                rewritten_rules.push(RewrittenRuleEntry {
                    original_rule: trimmed.to_string(),
                    original_target: orig_target.clone(),
                    rewritten_target: fallback_target.clone(),
                    reason: format!(
                        "MATCH rule referenced undefined target '{orig_target}'; redirected to fallback '{fallback_target}'"
                    ),
                });
            } else {
                filtered_rule_count += 1;
            }
            continue;
        }
        if let Some((entry, was_match)) = pending_rewrite {
            if was_match {
                rewritten_match_target = Some(entry.rewritten_target.clone());
            }
            rewritten_rules.push(entry);
        }
        sanitized_rules.push(rewritten);
    }

    let mut synthesized_match_fallback = false;
    if sanitized_rules.is_empty() && (had_non_empty_rules || !cfg.proxies.is_empty()) {
        sanitized_rules.push(format!("MATCH,{fallback_target}"));
        synthesized_match_fallback = true;
    }
    let kept_rule_count = sanitized_rules.len();
    cfg.rules = sanitized_rules;

    let effective_match_only = effective_match_only_target(cfg);
    let match_only_fallback = effective_match_only.is_some();
    let match_only_fallback_target = effective_match_only.or(rewritten_match_target);

    let surviving_groups: HashSet<&str> =
        cfg.proxy_groups.iter().map(|g| g.name.as_str()).collect();
    let downgraded_groups: Vec<DowngradedGroupEntry> = expansion_notes
        .downgraded_groups
        .into_iter()
        .filter(|d| surviving_groups.contains(d.name.as_str()))
        .collect();

    CompatibilityReport {
        skipped_proxies,
        pruned_rule_providers,
        emptied_groups,
        rewritten_rules,
        downgraded_groups,
        input_rule_count,
        kept_rule_count,
        filtered_rule_count,
        synthesized_match_fallback,
        match_only_fallback,
        match_only_fallback_target,
    }
}

pub(super) fn parse_yaml_str_with_compat(
    yaml: &str,
    strict_compat: bool,
) -> Result<(ClashConfig, CompatibilityReport)> {
    let mut root = parse_yaml_value_with_merges(yaml)?;
    let YamlValue::Object(ref mut map) = root else {
        return Err(ProxyError::Config(
            "YAML configuration root must be a key-value mapping".into(),
        ));
    };

    let non_string_yaml_rules = map
        .get("rules")
        .or_else(|| map.get("Rule"))
        .and_then(YamlValue::as_array)
        .map_or(0, |arr| {
            arr.iter()
                .filter(|v| !v.is_string() && !v.is_null())
                .count()
        });

    let mut pre_pruned_providers: Vec<PrunedRuleProvider> = Vec::new();
    if let Some(YamlValue::Object(rpmap)) = map
        .get("rule-providers")
        .or_else(|| map.get("Rule Provider"))
    {
        for (pname, pval) in rpmap {
            if !pval.is_null() && !pval.is_object() {
                pre_pruned_providers.push(PrunedRuleProvider {
                    name: pname.clone(),
                    provider_type: "invalid".to_string(),
                    format: "unknown".to_string(),
                    reason: "rule-provider entry must be a YAML mapping".to_string(),
                });
            }
        }
    }

    normalize_clash_yaml_root_mapping(map, true);

    let mut skipped = Vec::new();
    let mut first_err: Option<ProxyError> = None;
    let mut skipped_names = HashSet::new();

    if let Some(proxies_val) = map.get("proxies").cloned()
        && !proxies_val.is_null()
    {
        let YamlValue::Array(seq) = proxies_val else {
            return Err(ProxyError::Config(
                "'proxies' field in YAML must be a list".into(),
            ));
        };
        let mut kept_seq = Vec::with_capacity(seq.len());
        for (idx, item) in seq.into_iter().enumerate() {
            match validate_and_parse_single_yaml_proxy(idx, &item) {
                Ok(_) => kept_seq.push(item),
                Err((entry, err)) => {
                    skipped_names.insert(entry.name.clone());
                    skipped.push(entry);
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        for kept_item in &kept_seq {
            if let Some(pmap) = kept_item.as_object()
                && let Some(kept_name) = yaml_str_field(pmap, "name")
            {
                skipped_names.remove(kept_name.trim());
            }
        }
        if !skipped.is_empty() && kept_seq.is_empty() {
            if skipped.len() == 1 {
                return Err(first_err.unwrap_or_else(|| {
                    ProxyError::Config("no supported proxy nodes found in YAML profile".into())
                }));
            }
            let mut protos: Vec<String> = Vec::new();
            for s in &skipped {
                if !protos.contains(&s.protocol) {
                    protos.push(s.protocol.clone());
                }
            }
            let first_reason = first_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unsupported node configuration".to_string());
            return Err(ProxyError::Config(format!(
                "no supported proxy nodes found ({} entries skipped, protocols: {}; first reason: {})",
                skipped.len(),
                protos.join(", "),
                uri::redact_sensitive_text(
                    first_reason
                        .strip_prefix("Configuration error: ")
                        .unwrap_or(&first_reason)
                )
            )));
        }
        map.insert(yaml_key("proxies"), YamlValue::Array(kept_seq));
    }

    let expansion_notes = expand_proxy_groups_yaml(map, true);

    let mut cfg: ClashConfig = serde_path_to_error::deserialize(root).map_err(|e| {
        let path = e.path().to_string();
        let detail = uri::redact_sensitive_text(&e.inner().to_string());
        if path.is_empty() || path == "." {
            ProxyError::Config(format!("YAML parse error: {detail}"))
        } else {
            ProxyError::Config(format!(
                "YAML parse error at '{}': {detail}",
                uri::redact_sensitive_text(&path)
            ))
        }
    })?;

    cfg.normalize_secret();
    cfg.sync_root_hosts_into_dns();
    cfg.sanitize_tun_route_exclude_address();

    let compat = sanitize_subscription_groups_and_rules(
        &mut cfg,
        &skipped_names,
        skipped,
        expansion_notes,
        pre_pruned_providers,
        non_string_yaml_rules,
    );

    if strict_compat {
        compat.check_strict()?;
    }

    cfg.validate()?;
    Ok((cfg, compat))
}

pub(super) fn yaml_str_field<'a>(map: &'a YamlMap, key: &str) -> Option<&'a str> {
    map.get(key).and_then(YamlValue::as_str)
}

pub(super) fn yaml_mapping_explicitly_disabled(map: &YamlMap) -> bool {
    for key in ["enable", "enabled"] {
        if let Some(v) = map.get(key) {
            match v {
                YamlValue::Bool(false) => return true,
                YamlValue::Number(n) if n.as_i64() == Some(0) => return true,
                YamlValue::String(s)
                    if matches!(
                        s.trim().to_ascii_lowercase().as_str(),
                        "false" | "0" | "no" | "off"
                    ) =>
                {
                    return true;
                }
                _ => {}
            }
        }
    }
    false
}

pub(super) fn yaml_value_is_effectively_empty(val: &YamlValue) -> bool {
    match val {
        YamlValue::Null => true,
        YamlValue::Bool(b) => !*b,
        YamlValue::String(s) => s.trim().is_empty(),
        YamlValue::Array(seq) => seq.is_empty() || seq.iter().all(yaml_value_is_effectively_empty),
        YamlValue::Object(m) => {
            m.is_empty()
                || yaml_mapping_explicitly_disabled(m)
                || m.values().all(yaml_value_is_effectively_empty)
        }
        _ => false,
    }
}

pub(super) fn yaml_has_non_null_key(map: &YamlMap, key: &str) -> bool {
    map.get(key)
        .is_some_and(|v| !yaml_value_is_effectively_empty(v))
}

pub(super) fn validate_raw_yaml_proxy_mapping(
    idx: usize,
    item: &YamlValue,
) -> std::result::Result<(), (SkippedProxyEntry, ProxyError)> {
    let fallback_name = format!("proxies[{idx}]");
    let YamlValue::Object(pmap) = item else {
        let err = ProxyError::Config(format!("proxies[{idx}] must be a YAML mapping"));
        return Err((
            SkippedProxyEntry {
                name: fallback_name,
                protocol: "unknown".to_string(),
                reason: err.to_string(),
            },
            err,
        ));
    };

    let name = yaml_str_field(pmap, "name")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&fallback_name)
        .to_string();
    let ptype = yaml_str_field(pmap, "type").map(str::trim).unwrap_or("");
    let ptype_lc = ptype.to_ascii_lowercase();

    let fail = |msg: String| -> (SkippedProxyEntry, ProxyError) {
        let redacted = uri::redact_sensitive_text(&msg);
        (
            SkippedProxyEntry {
                name: name.clone(),
                protocol: if ptype_lc.is_empty() {
                    "unknown".to_string()
                } else {
                    ptype_lc.clone()
                },
                reason: redacted.clone(),
            },
            ProxyError::Config(redacted),
        )
    };

    match ptype_lc.as_str() {
        "vless" => {
            for net_key in ["network", "transport"] {
                if let Some(net) = yaml_str_field(pmap, net_key) {
                    let n = net.trim();
                    if !n.is_empty()
                        && !n.eq_ignore_ascii_case("tcp")
                        && !n.eq_ignore_ascii_case("raw")
                        && !n.eq_ignore_ascii_case("ws")
                    {
                        return Err(fail(format!(
                            "VLESS proxy '{name}' specifies unsupported {net_key} '{n}' (gRPC/HTTPUpgrade transports are not supported; supported: tcp, ws)"
                        )));
                    }
                }
            }
            if let Some(sec) = yaml_str_field(pmap, "security") {
                let s = sec.trim();
                if !s.is_empty()
                    && !s.eq_ignore_ascii_case("none")
                    && !s.eq_ignore_ascii_case("tls")
                    && !s.eq_ignore_ascii_case("reality")
                {
                    return Err(fail(format!(
                        "VLESS proxy '{name}' uses unsupported security '{s}' (supported: none, tls, reality)"
                    )));
                }
            }
            for unsupported_key in [
                "grpc-opts",
                "h2-opts",
                "http-opts",
                "v2ray-http-upgrade",
                "smux",
                "ech-opts",
            ] {
                if yaml_has_non_null_key(pmap, unsupported_key) {
                    return Err(fail(format!(
                        "VLESS proxy '{name}' includes unsupported option '{unsupported_key}' (gRPC/H2/Multiplex transports are not supported)"
                    )));
                }
            }
        }
        "vmess" => {
            for net_key in ["network", "transport"] {
                if let Some(net) = yaml_str_field(pmap, net_key) {
                    let n = net.trim();
                    if !n.is_empty()
                        && !n.eq_ignore_ascii_case("tcp")
                        && !n.eq_ignore_ascii_case("ws")
                    {
                        return Err(fail(format!(
                            "VMess proxy '{name}' specifies unsupported {net_key} '{n}' (supported: tcp, ws)"
                        )));
                    }
                }
            }
            for unsupported_key in [
                "grpc-opts",
                "h2-opts",
                "http-opts",
                "v2ray-http-upgrade",
                "smux",
                "reality-opts",
            ] {
                if yaml_has_non_null_key(pmap, unsupported_key) {
                    return Err(fail(format!(
                        "VMess proxy '{name}' includes unsupported option '{unsupported_key}'"
                    )));
                }
            }
        }
        "hysteria2" => {
            for unsupported_key in [
                "ca",
                "ca-str",
                "smux",
                "ws-opts",
                "grpc-opts",
                "reality-opts",
            ] {
                if yaml_has_non_null_key(pmap, unsupported_key) {
                    return Err(fail(format!(
                        "Hysteria2 proxy '{name}' includes unsupported option '{unsupported_key}'"
                    )));
                }
            }
        }
        "tuic" => {
            if yaml_has_non_null_key(pmap, "token") && !yaml_has_non_null_key(pmap, "uuid") {
                return Err(fail(format!(
                    "TUIC proxy '{name}' uses legacy TUIC v4 'token' authentication (only TUIC v5 with 'uuid' and 'password' is supported)"
                )));
            }
            for unsupported_key in [
                "ca",
                "ca-str",
                "smux",
                "ws-opts",
                "grpc-opts",
                "reality-opts",
            ] {
                if yaml_has_non_null_key(pmap, unsupported_key) {
                    return Err(fail(format!(
                        "TUIC proxy '{name}' includes unsupported option '{unsupported_key}'"
                    )));
                }
            }
        }
        "ss" => {
            for unsupported_key in ["plugin", "plugin-opts", "smux", "v2ray-plugin"] {
                if yaml_has_non_null_key(pmap, unsupported_key) {
                    return Err(fail(format!(
                        "Shadowsocks proxy '{name}' includes unsupported option '{unsupported_key}' (SIP003 plugins and smux are not supported)"
                    )));
                }
            }
        }
        "anytls" => {
            if let Some(net) = yaml_str_field(pmap, "network") {
                let n = net.trim();
                if !n.is_empty() && !n.eq_ignore_ascii_case("tcp") {
                    return Err(fail(format!(
                        "AnyTLS proxy '{name}' specifies unsupported network '{n}' (only TCP is supported)"
                    )));
                }
            }
            for unsupported_key in ["ws-opts", "grpc-opts", "h2-opts", "reality-opts"] {
                if yaml_has_non_null_key(pmap, unsupported_key) {
                    return Err(fail(format!(
                        "AnyTLS proxy '{name}' includes unsupported option '{unsupported_key}'"
                    )));
                }
            }
        }
        "trojan" => {
            for net_key in ["network", "transport"] {
                if let Some(net) = yaml_str_field(pmap, net_key) {
                    let n = net.trim();
                    if !n.is_empty()
                        && !n.eq_ignore_ascii_case("tcp")
                        && !n.eq_ignore_ascii_case("ws")
                    {
                        return Err(fail(format!(
                            "Trojan proxy '{name}' specifies unsupported {net_key} '{n}' (supported: tcp, ws)"
                        )));
                    }
                }
            }
            for unsupported_key in [
                "grpc-opts",
                "reality-opts",
                "ss-opts",
                "smux",
                "v2ray-http-upgrade",
            ] {
                if yaml_has_non_null_key(pmap, unsupported_key) {
                    return Err(fail(format!(
                        "Trojan proxy '{name}' includes unsupported option '{unsupported_key}'"
                    )));
                }
            }
        }
        "socks5" | "http" => {
            for unsupported_key in ["smux", "ws-opts", "grpc-opts", "reality-opts"] {
                if yaml_has_non_null_key(pmap, unsupported_key) {
                    return Err(fail(format!(
                        "{ptype_lc} proxy '{name}' includes unsupported option '{unsupported_key}'"
                    )));
                }
            }
        }
        "naive" => {
            for unsupported_key in ["ws-opts", "grpc-opts", "reality-opts", "smux"] {
                if yaml_has_non_null_key(pmap, unsupported_key) {
                    return Err(fail(format!(
                        "NaiveProxy proxy '{name}' includes unsupported option '{unsupported_key}'"
                    )));
                }
            }
        }
        other => {
            return Err(fail(format!(
                "proxy '{name}' uses unsupported protocol type '{other}' (supported: ss, vmess, vless, trojan, hysteria2, tuic, anytls, naive, socks5, http)"
            )));
        }
    }
    Ok(())
}

pub(super) fn validate_and_parse_single_yaml_proxy(
    idx: usize,
    item: &YamlValue,
) -> std::result::Result<ProxyNodeConfig, (SkippedProxyEntry, ProxyError)> {
    validate_raw_yaml_proxy_mapping(idx, item)?;
    let fallback_name = format!("proxies[{idx}]");
    let (name, proto) = match item {
        YamlValue::Object(pmap) => (
            yaml_str_field(pmap, "name")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&fallback_name)
                .to_string(),
            yaml_str_field(pmap, "type")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_else(|| "unknown".to_string()),
        ),
        _ => (fallback_name, "unknown".to_string()),
    };
    let node: ProxyNodeConfig = serde_path_to_error::deserialize(item.clone()).map_err(|e| {
        let path = e.path().to_string();
        let detail = uri::redact_sensitive_text(&e.inner().to_string());
        let redacted = if path.is_empty() || path == "." {
            format!("YAML proxy '{name}' parse error: {detail}")
        } else {
            format!(
                "YAML proxy '{name}' parse error at '{}': {detail}",
                uri::redact_sensitive_text(&path)
            )
        };
        (
            SkippedProxyEntry {
                name: name.clone(),
                protocol: proto.clone(),
                reason: redacted.clone(),
            },
            ProxyError::Config(redacted),
        )
    })?;
    if let Err(err) = validate_single_proxy_node(&node) {
        let redacted = uri::redact_sensitive_text(&err.to_string());
        return Err((
            SkippedProxyEntry {
                name,
                protocol: proto,
                reason: redacted.clone(),
            },
            ProxyError::Config(redacted),
        ));
    }
    Ok(node)
}

pub(super) fn validate_raw_yaml_proxies(root_map: &YamlMap) -> Result<()> {
    let Some(proxies_val) = root_map.get("proxies") else {
        return Ok(());
    };
    if proxies_val.is_null() {
        return Ok(());
    };
    let YamlValue::Array(seq) = proxies_val else {
        return Err(ProxyError::Config(
            "'proxies' field in YAML must be a list".into(),
        ));
    };

    for (idx, item) in seq.iter().enumerate() {
        validate_raw_yaml_proxy_mapping(idx, item).map_err(|(_, err)| err)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emptied_groups_fail_closed_to_reject_and_preserve_explicit_direct() {
        let yaml = r#"
mode: rule
proxies:
  - name: Good-HK
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: Bad-US-SSR
    type: ssr
    server: us.example.com
    port: 8388
    password: secret-us-password
proxy-groups:
  - name: Main-Proxy
    type: select
    proxies: [Good-HK, DIRECT]
  - name: US-Only-Skipped
    type: select
    proxies: [Bad-US-SSR]
  - name: US-Filter-Empty
    type: url-test
    include-all: true
    filter: "(?i)US|UnitedStates"
    url: http://www.gstatic.com/generate_204
    interval: 300
  - name: US-With-Explicit-Direct
    type: select
    proxies: [Bad-US-SSR, DIRECT]
  - name: CycleA
    type: select
    proxies: [CycleB]
  - name: CycleB
    type: select
    proxies: [CycleA]
rules:
  - DOMAIN-SUFFIX,us.example.org,US-Only-Skipped
  - MATCH,Main-Proxy
"#;
        let (cfg, compat) =
            ClashConfig::from_yaml_str_sanitized_with_compat(yaml).expect("safe compat parse");

        // 1. Group emptied by skipped nodes must fail closed to ["REJECT"] (never backfilled with Good-HK).
        let us_skipped = cfg
            .proxy_groups
            .iter()
            .find(|g| g.name == "US-Only-Skipped")
            .unwrap();
        assert_eq!(us_skipped.proxies, vec!["REJECT".to_string()]);

        // 2. Group emptied by unmatched filter regex must fail closed to ["REJECT"].
        let us_filter = cfg
            .proxy_groups
            .iter()
            .find(|g| g.name == "US-Filter-Empty")
            .unwrap();
        assert_eq!(us_filter.proxies, vec!["REJECT".to_string()]);

        // 3. Group that explicitly listed DIRECT preserves ["DIRECT"] and is NOT forced to REJECT.
        let us_direct = cfg
            .proxy_groups
            .iter()
            .find(|g| g.name == "US-With-Explicit-Direct")
            .unwrap();
        assert_eq!(us_direct.proxies, vec!["DIRECT".to_string()]);

        // 4. Cycle break leaves CycleB empty -> must fail closed to ["REJECT"] (never Good-HK or DIRECT).
        let cycle_b = cfg
            .proxy_groups
            .iter()
            .find(|g| g.name == "CycleB")
            .unwrap();
        assert_eq!(cycle_b.proxies, vec!["REJECT".to_string()]);

        // 5. All emptied groups recorded with exact reasons & fallbacks.
        assert_eq!(compat.emptied_groups.len(), 3);
        let by_name: HashMap<&str, &EmptiedGroupEntry> = compat
            .emptied_groups
            .iter()
            .map(|e| (e.name.as_str(), e))
            .collect();
        assert_eq!(
            by_name["US-Only-Skipped"].reason,
            EmptiedGroupReason::SkippedNodes
        );
        assert_eq!(by_name["US-Only-Skipped"].fallback, "REJECT");
        assert_eq!(
            by_name["US-Filter-Empty"].reason,
            EmptiedGroupReason::EmptyFilter
        );
        assert_eq!(by_name["US-Filter-Empty"].fallback, "REJECT");
        assert_eq!(by_name["CycleB"].reason, EmptiedGroupReason::CycleBreak);
        assert_eq!(by_name["CycleB"].fallback, "REJECT");
        assert!(!by_name.contains_key("US-With-Explicit-Direct"));

        // 6. Persisted YAML must reload cleanly under strict `ClashConfig::from_yaml_str`.
        let persisted = cfg.to_yaml_string().unwrap();
        assert!(ClashConfig::from_yaml_str(&persisted).is_ok());
    }

    #[test]
    fn skipped_concrete_node_rules_rewrite_fail_closed_to_reject_and_match_records_fallback() {
        let yaml = r#"
mode: rule
proxies:
  - name: Good-HK
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: Bad-US-SSR
    type: ssr
    server: us.example.com
    port: 8388
    password: secret-us-password
proxy-groups:
  - name: Main-Proxy
    type: select
    proxies: [Good-HK, DIRECT]
rules:
  - DOMAIN-SUFFIX,bank.us,Bad-US-SSR
  - IP-CIDR,1.2.3.0/24,Bad-US-SSR,no-resolve
  - MATCH,Bad-US-SSR
"#;
        let (cfg, compat) =
            ClashConfig::from_yaml_str_sanitized_with_compat(yaml).expect("safe compat parse");

        // Non-MATCH rules referencing skipped concrete node MUST rewrite to REJECT (preserving options).
        assert_eq!(
            cfg.rules,
            vec![
                "DOMAIN-SUFFIX,bank.us,REJECT".to_string(),
                "IP-CIDR,1.2.3.0/24,REJECT,no-resolve".to_string(),
                "MATCH,Main-Proxy".to_string(),
            ]
        );
        assert_eq!(compat.rewritten_rules.len(), 3);
        assert_eq!(compat.rewritten_rules[0].original_target, "Bad-US-SSR");
        assert_eq!(compat.rewritten_rules[0].rewritten_target, "REJECT");
        assert_eq!(compat.rewritten_rules[1].original_target, "Bad-US-SSR");
        assert_eq!(compat.rewritten_rules[1].rewritten_target, "REJECT");
        assert_eq!(compat.rewritten_rules[2].original_target, "Bad-US-SSR");
        assert_eq!(compat.rewritten_rules[2].rewritten_target, "Main-Proxy");
        assert_eq!(
            compat.match_only_fallback_target.as_deref(),
            Some("Main-Proxy")
        );
    }

    #[test]
    fn pruned_rule_providers_and_group_downgrades_tracked_in_compat_report() {
        let yaml = r#"
mode: rule
proxies:
  - name: Good-HK
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: Chain-Relay
    type: relay
    proxies: [Good-HK]
  - name: Smart-Auto
    type: smart
    proxies: [Good-HK]
  - name: Mystery-Group
    type: futuristic-lb
    proxies: [Good-HK]
rule-providers:
  mihomo_mrs:
    type: http
    behavior: domain
    format: mrs
    url: https://example.com/rules.mrs
  local_file:
    type: file
    behavior: domain
    path: ./rules/local.yaml
  broken_http:
    type: http
    behavior: domain
    url: not-a-valid-url
  valid_http:
    type: http
    behavior: domain
    url: https://example.com/ok.yaml
rules:
  - RULE-SET,mihomo_mrs,Chain-Relay
  - RULE-SET,valid_http,Smart-Auto
  - MATCH,Chain-Relay
"#;
        let (cfg, compat) =
            ClashConfig::from_yaml_str_sanitized_with_compat(yaml).expect("safe compat parse");

        // Pruned rule-providers captured deterministically (sorted by name)
        assert_eq!(cfg.rule_providers.len(), 1);
        assert!(cfg.rule_providers.contains_key("valid_http"));
        assert_eq!(compat.pruned_rule_providers.len(), 3);
        let pruned_names: Vec<&str> = compat
            .pruned_rule_providers
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(
            pruned_names,
            vec!["broken_http", "local_file", "mihomo_mrs"]
        );
        assert_eq!(compat.pruned_rule_providers[1].provider_type, "file");
        assert_eq!(compat.pruned_rule_providers[2].format, "mrs");
        // Rule referencing pruned mrs provider is counted in filtered_rule_count
        assert_eq!(compat.filtered_rule_count, 1);

        // Downgraded groups captured with original and mapped types
        assert_eq!(compat.downgraded_groups.len(), 3);
        let dg_map: HashMap<&str, &DowngradedGroupEntry> = compat
            .downgraded_groups
            .iter()
            .map(|d| (d.name.as_str(), d))
            .collect();
        assert_eq!(dg_map["Chain-Relay"].original_type, "relay");
        assert_eq!(dg_map["Chain-Relay"].mapped_type, "select");
        assert!(dg_map["Chain-Relay"].is_strict_violation());

        assert_eq!(dg_map["Smart-Auto"].original_type, "smart");
        assert_eq!(dg_map["Smart-Auto"].mapped_type, "url-test");
        assert!(!dg_map["Smart-Auto"].is_strict_violation());

        assert_eq!(dg_map["Mystery-Group"].original_type, "futuristic-lb");
        assert_eq!(dg_map["Mystery-Group"].mapped_type, "select");
        assert!(dg_map["Mystery-Group"].is_strict_violation());
    }

    #[test]
    fn strict_compat_rejects_every_incompatibility_category_and_accepts_clean_config() {
        let clean_yaml = r#"
mode: rule
proxies:
  - name: Good-HK
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: PROXY
    type: select
    proxies: [Good-HK, DIRECT]
rules:
  - DOMAIN-SUFFIX,example.com,PROXY
  - MATCH,DIRECT
"#;
        let (_, clean_compat) = ClashConfig::from_yaml_str_with_compat(clean_yaml, true)
            .expect("clean YAML passes strict");
        assert!(!clean_compat.has_strict_violations());

        let cases: &[(&str, &str, &str)] = &[
            (
                "unsupported proxy protocol",
                r#"
proxies:
  - name: Good-HK
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: Bad-SSR
    type: ssr
    server: ssr.example.com
    port: 8388
    password: secret
proxy-groups:
  - name: PROXY
    type: select
    proxies: [Good-HK]
rules:
  - MATCH,PROXY
"#,
                "unsupported proxy node",
            ),
            (
                "pruned mrs rule-provider",
                r#"
proxies:
  - name: Good-HK
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: PROXY
    type: select
    proxies: [Good-HK]
rule-providers:
  bin_rules:
    type: http
    behavior: domain
    format: mrs
    url: https://example.com/a.mrs
rules:
  - MATCH,PROXY
"#,
                "rule-provider",
            ),
            (
                "pruned file rule-provider",
                r#"
proxies:
  - name: Good-HK
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: PROXY
    type: select
    proxies: [Good-HK]
rule-providers:
  local_rules:
    type: file
    behavior: domain
    path: ./rules.yaml
rules:
  - MATCH,PROXY
"#,
                "rule-provider",
            ),
            (
                "unsupported filtered rule",
                r#"
proxies:
  - name: Good-HK
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: PROXY
    type: select
    proxies: [Good-HK]
rules:
  - SUB-RULE,(NETWORK,tcp),SUB-GROUP
  - MATCH,PROXY
"#,
                "unsupported/invalid rule",
            ),
            (
                "emptied filter group",
                r#"
proxies:
  - name: Good-HK
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: PROXY
    type: select
    proxies: [Good-HK]
  - name: US-Only
    type: select
    include-all: true
    filter: "(?i)US"
rules:
  - MATCH,PROXY
"#,
                "emptied proxy-group",
            ),
            (
                "rewritten MATCH rule target",
                r#"
proxies:
  - name: Good-HK
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: PROXY
    type: select
    proxies: [Good-HK]
rules:
  - DOMAIN-SUFFIX,example.com,PROXY
  - MATCH,NonExistentGroup
"#,
                "rewritten rule target",
            ),
            (
                "relay group downgrade",
                r#"
proxies:
  - name: Good-HK
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: MultiHop
    type: relay
    proxies: [Good-HK]
rules:
  - MATCH,MultiHop
"#,
                "downgraded proxy-group",
            ),
        ];

        for (label, case_yaml, expected_substr) in cases {
            let err = ClashConfig::from_yaml_str_with_compat(case_yaml, true)
                .expect_err(&format!("strict_compat must reject {label}"))
                .to_string();
            assert!(
                err.contains("Strict compatibility mode rejected"),
                "case '{label}': missing strict header in error: {err}"
            );
            assert!(
                err.contains(expected_substr),
                "case '{label}': expected '{expected_substr}' in error: {err}"
            );
        }
    }
}
