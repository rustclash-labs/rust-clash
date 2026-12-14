import React, { useState } from "react";
import {
  clashApi,
  importProfile,
  readClipboardText,
  updateProfileSettings,
} from "../api";
import {
  ChevronDownIcon,
  ChevronRightIcon,
  CloseIcon,
  PlusIcon,
  RefreshIcon,
} from "../components/Icons";
import { useI18n } from "../i18n";
import type {
  CompatibilityReport,
  ConfigAuditReport,
  ConfigDiffSummary,
  DowngradedGroupEntry,
  EmptiedGroupEntry,
  ProfileMetadata,
  ProfilesSnapshot,
  PrunedRuleProvider,
  RewrittenRuleEntry,
  RuleSanitizationReport,
  SkippedProxyEntry,
} from "../types";
import { formatBytes, formatRelativeTime } from "../utils/format";
import {
  summarizeSkippedUnsupported,
  type SkippedProtocolGroup,
} from "../utils/statusModel.mjs";

interface ProfilesViewProps {
  profilesSnapshot: ProfilesSnapshot | null;
  onReloaded: () => Promise<void>;
}

interface CompatDetails {
  hasAnyIssue: boolean;
  skippedTotal: number;
  skippedGroups: SkippedProtocolGroup[];
  protocolsSummaryZh: string;
  protocolsSummaryEn: string;
  emptiedGroups: EmptiedGroupEntry[];
  rewrittenRules: RewrittenRuleEntry[];
  prunedProviders: PrunedRuleProvider[];
  downgradedGroups: DowngradedGroupEntry[];
  inputRuleCount: number;
  keptRuleCount: number;
  filteredRuleCount: number;
  matchOnlyFallback: boolean;
  matchOnlyFallbackTarget: string | null;
}

function buildCompatDetails(
  compat?: CompatibilityReport | null,
  fallbackSkipped?: SkippedProxyEntry[],
  fallbackRuleRep?: RuleSanitizationReport | null,
): CompatDetails {
  const skippedRaw =
    compat?.skipped_proxies && compat.skipped_proxies.length > 0
      ? compat.skipped_proxies
      : (fallbackSkipped ?? []);
  const skippedSummary = summarizeSkippedUnsupported(skippedRaw);
  const emptiedGroups = compat?.emptied_groups ?? [];
  const rewrittenRules = compat?.rewritten_rules ?? [];
  const prunedProviders = compat?.pruned_rule_providers ?? [];
  const downgradedGroups = compat?.downgraded_groups ?? [];
  const inputRuleCount =
    compat?.input_rule_count ?? fallbackRuleRep?.input_rule_count ?? 0;
  const keptRuleCount =
    compat?.kept_rule_count ?? fallbackRuleRep?.kept_rule_count ?? 0;
  const filteredRuleCount =
    compat?.filtered_rule_count ?? fallbackRuleRep?.filtered_rule_count ?? 0;
  const matchOnlyFallback = Boolean(
    compat?.match_only_fallback ?? fallbackRuleRep?.match_only_fallback ?? false,
  );
  const matchOnlyFallbackTarget =
    compat?.match_only_fallback_target ??
    fallbackRuleRep?.match_fallback_target ??
    null;

  const hasAnyIssue =
    skippedSummary.total > 0 ||
    emptiedGroups.length > 0 ||
    rewrittenRules.length > 0 ||
    prunedProviders.length > 0 ||
    downgradedGroups.length > 0 ||
    filteredRuleCount > 0 ||
    matchOnlyFallback ||
    Boolean(matchOnlyFallbackTarget);

  return {
    hasAnyIssue,
    skippedTotal: skippedSummary.total,
    skippedGroups: skippedSummary.groups,
    protocolsSummaryZh: skippedSummary.protocolsSummaryZh,
    protocolsSummaryEn: skippedSummary.protocolsSummaryEn,
    emptiedGroups,
    rewrittenRules,
    prunedProviders,
    downgradedGroups,
    inputRuleCount,
    keptRuleCount,
    filteredRuleCount,
    matchOnlyFallback,
    matchOnlyFallbackTarget,
  };
}

type ProfileOperationReport =
  | {
      kind: "import";
      profileName: string;
      addedNodes: number;
      totalNodes: number;
      skippedDuplicates: number;
      compat: CompatDetails;
    }
  | {
      kind: "refresh";
      profileName: string;
      proxyCount: number;
      manualCount: number;
      auditScore?: number;
      auditGrade?: string;
      diff?: ConfigDiffSummary | null;
      compat: CompatDetails;
    };

const INTERVAL_OPTIONS: Array<{
  value: number;
  zh: string;
  en: string;
}> = [
  { value: 86400, zh: "每 24 小时 (推荐)", en: "Every 24h (Recommended)" },
  { value: 43200, zh: "每 12 小时", en: "Every 12h" },
  { value: 21600, zh: "每 6 小时", en: "Every 6h" },
  { value: 3600, zh: "每 1 小时", en: "Every 1h" },
  { value: 0, zh: "关闭自动更新（仅手动）", en: "Off (Manual only)" },
];

function normalizeIntervalOption(secs?: number | null): number {
  if (!secs || secs <= 0) return 0;
  if (secs <= 3600) return 3600;
  if (secs <= 21600) return 21600;
  if (secs <= 43200) return 43200;
  return 86400;
}

export const ProfilesView: React.FC<ProfilesViewProps> = ({
  profilesSnapshot,
  onReloaded,
}) => {
  const { lang, tr } = useI18n();

  const [profileName, setProfileName] = useState("");
  const [importInput, setImportInput] = useState("");
  const [autoIntervalSecs, setAutoIntervalSecs] = useState<number>(86400);
  const [strictCompat, setStrictCompat] = useState<boolean>(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [toast, setToast] = useState<{ ok: boolean; text: string } | null>(null);
  const [opReport, setOpReport] = useState<ProfileOperationReport | null>(null);
  const [showSkippedDetail, setShowSkippedDetail] = useState(false);

  // YAML Editor Modal state
  const [yamlModalOpen, setYamlModalOpen] = useState(false);
  const [yamlTargetId, setYamlTargetId] = useState<string | null>(null);
  const [yamlTargetName, setYamlTargetName] = useState("");
  const [yamlText, setYamlText] = useState("");
  const [yamlBusy, setYamlBusy] = useState<"audit" | "save" | null>(null);
  const [yamlMsg, setYamlMsg] = useState<{ ok: boolean; text: string } | null>(
    null,
  );
  const [auditReport, setAuditReport] = useState<ConfigAuditReport | null>(
    null,
  );
  const [diffSummary, setDiffSummary] = useState<ConfigDiffSummary | null>(
    null,
  );

  const handlePasteClipboard = async () => {
    const clip = await readClipboardText();
    if (clip && clip.trim()) {
      setImportInput(clip.trim());
    } else {
      setToast({
        ok: false,
        text: tr(
          "剪贴板为空或需要授权，请直接在输入框中粘贴",
          "Clipboard is empty or blocked — paste directly into the input box",
        ),
      });
    }
  };

  const handleQuickImport = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = importInput.trim();
    if (!trimmed) {
      setToast({
        ok: false,
        text: tr(
          "请输入 https:// 订阅链接、节点分享链接或 Clash YAML",
          "Please enter an https:// subscription URL, share links, or Clash YAML",
        ),
      });
      return;
    }

    setBusyId("import");
    setToast(null);
    try {
      const requestedName = profileName.trim();
      const intervalArg = autoIntervalSecs > 0 ? autoIntervalSecs : null;
      const activeProfile = profilesSnapshot?.profiles.find(
        (p) => p.id === profilesSnapshot.active_profile_id,
      );
      const shouldAutoSelect = !activeProfile || activeProfile.proxy_count === 0;
      const res = await importProfile(
        trimmed,
        requestedName || undefined,
        shouldAutoSelect,
        intervalArg,
        strictCompat,
      );
      setProfileName("");
      setImportInput("");
      await onReloaded();

      const addedNodes = Array.isArray(res["added-nodes"])
        ? res["added-nodes"].length
        : (res.count ?? 0);
      const totalNodes = res["total-nodes"] ?? res.count ?? addedNodes;
      const skippedDuplicates = res["skipped-duplicates"] ?? 0;
      const compat = buildCompatDetails(
        res["compatibility-report"],
        res["skipped-unsupported"],
        res["rule-sanitization"],
      );

      setShowSkippedDetail(false);
      setOpReport({
        kind: "import",
        profileName:
          requestedName ||
          tr("新导入订阅配置", "Imported Subscription"),
        addedNodes,
        totalNodes,
        skippedDuplicates,
        compat,
      });
    } catch (err) {
      setToast({
        ok: false,
        text: tr(
          `导入未成功（原有配置未受影响）：${err instanceof Error ? err.message : String(err)}`,
          `Import failed (existing profile preserved): ${err instanceof Error ? err.message : String(err)}`,
        ),
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleCreateBlankProfile = async () => {
    setBusyId("blank");
    setToast(null);
    try {
      const idx = (profilesSnapshot?.profiles.length ?? 0) + 1;
      const defaultName =
        profileName.trim() ||
        (lang === "zh" ? `本地配置 ${idx}` : `Local Profile ${idx}`);
      const starterYaml = [
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: info",
        "proxies: []",
        "rules:",
        "  - MATCH,DIRECT",
        "",
      ].join("\n");
      const res = await clashApi.createProfile({
        name: defaultName,
        yaml: starterYaml,
        activate: true,
      });
      setProfileName("");
      await onReloaded();
      setToast({
        ok: true,
        text: tr(
          `已新建并启用空白配置「${res.profile.name}」`,
          `Created and activated blank profile '${res.profile.name}'`,
        ),
      });
    } catch (err) {
      setToast({
        ok: false,
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleActivate = async (p: ProfileMetadata) => {
    setBusyId(p.id);
    setToast(null);
    try {
      await clashApi.activateProfile(p.id);
      await onReloaded();
      setToast({
        ok: true,
        text: tr(
          `已切换至配置「${p.name}」`,
          `Activated profile '${p.name}'`,
        ),
      });
    } catch (err) {
      setToast({
        ok: false,
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleRefresh = async (p: ProfileMetadata) => {
    setBusyId(`refresh:${p.id}`);
    setToast(null);
    try {
      const res = await clashApi.refreshProfile(p.id, strictCompat);
      await onReloaded();
      const manualCount = res.profile.manual_proxy_count ?? 0;
      const compat = buildCompatDetails(
        res["compatibility-report"],
        res["skipped-unsupported"],
        res["rule-sanitization"],
      );
      setShowSkippedDetail(false);
      setOpReport({
        kind: "refresh",
        profileName: res.profile.name,
        proxyCount: res.profile.proxy_count,
        manualCount,
        auditScore: res.audit_score,
        auditGrade: res.audit_grade,
        diff: res.diff ?? null,
        compat,
      });
    } catch (err) {
      setToast({
        ok: false,
        text: tr(
          `订阅更新失败（已安全保留上一份可用配置与手动节点）：${err instanceof Error ? err.message : String(err)}`,
          `Subscription refresh failed (previous working configuration preserved): ${err instanceof Error ? err.message : String(err)}`,
        ),
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleUpdateAutoInterval = async (
    p: ProfileMetadata,
    nextSecs: number,
  ) => {
    setBusyId(`interval:${p.id}`);
    setToast(null);
    try {
      await updateProfileSettings(p.id, {
        auto_update_interval_secs: nextSecs > 0 ? nextSecs : null,
      });
      await onReloaded();
      const labelObj = INTERVAL_OPTIONS.find((o) => o.value === nextSecs);
      const label = labelObj
        ? lang === "zh"
          ? labelObj.zh
          : labelObj.en
        : String(nextSecs);
      setToast({
        ok: true,
        text: tr(
          `已将「${p.name}」更新频率设为：${label}`,
          `Updated '${p.name}' auto-refresh to: ${label}`,
        ),
      });
    } catch (err) {
      setToast({
        ok: false,
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (p: ProfileMetadata) => {
    setBusyId(`del:${p.id}`);
    setToast(null);
    try {
      await clashApi.deleteProfile(p.id);
      await onReloaded();
      setToast({
        ok: true,
        text: tr(`已删除配置「${p.name}」`, `Deleted profile '${p.name}'`),
      });
    } catch (err) {
      setToast({
        ok: false,
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleOpenEditYaml = async (p: ProfileMetadata) => {
    setBusyId(`yaml:${p.id}`);
    setToast(null);
    setYamlMsg(null);
    setAuditReport(null);
    setDiffSummary(null);
    try {
      const raw = await clashApi.getProfileRawYaml(p.id, false);
      setYamlTargetId(p.id);
      setYamlTargetName(p.name);
      setYamlText(raw.yaml);
      setYamlModalOpen(true);
    } catch (err) {
      setToast({
        ok: false,
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleDownloadRedactedYaml = () => {
    if (!yamlText.trim()) return;
    const blob = new Blob([yamlText], { type: "text/yaml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    const safeSlug = (yamlTargetName || "profile")
      .replace(/[^a-zA-Z0-9_-]+/g, "-")
      .replace(/^-|-$/g, "");
    a.download = `rustclash-${safeSlug || "profile"}-redacted.yaml`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    setYamlMsg({
      ok: true,
      text: tr(
        "已导出脱敏 YAML（密码与 UUID 已隐去为 ***REDACTED***，适合安全分享排障，不可直接作为跨设备含密钥完整备份）",
        "Exported redacted YAML (secrets masked as ***REDACTED*** — safe for sharing/editing, not a full credential backup)",
      ),
    });
  };

  const handleAuditDraft = async () => {
    if (!yamlText.trim()) return;
    setYamlBusy("audit");
    setYamlMsg(null);
    try {
      const res = await clashApi.postConfigAudit(yamlText, true);
      setAuditReport(res.audit);
      setDiffSummary(res.diff ?? null);
      setYamlMsg({
        ok: true,
        text: tr(
          `配置体检完成：评分 ${res.audit.score}/100（等级 ${res.audit.grade}），共 ${res.audit.findings.length} 项提示`,
          `Audit complete: Score ${res.audit.score}/100 (Grade ${res.audit.grade}), ${res.audit.findings.length} finding(s)`,
        ),
      });
    } catch (err) {
      setYamlMsg({
        ok: false,
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setYamlBusy(null);
    }
  };

  const handleSaveYaml = async () => {
    if (!yamlText.trim()) return;
    setYamlBusy("save");
    setYamlMsg(null);
    try {
      const isEditingActive =
        !yamlTargetId || yamlTargetId === profilesSnapshot?.active_profile_id;
      if (yamlTargetId) {
        await clashApi.saveProfileRawYaml(yamlTargetId, yamlText);
      } else {
        await clashApi.reloadYaml(yamlText);
      }
      await onReloaded();
      setYamlModalOpen(false);
      setToast({
        ok: true,
        text: isEditingActive
          ? tr(
              "YAML 配置已验证并热重载生效",
              "YAML configuration validated and hot-reloaded",
            )
          : tr(
              `配置「${yamlTargetName}」YAML 已验证并保存（当前激活配置保持不变）`,
              `Saved validated YAML for '${yamlTargetName}' without switching active profile`,
            ),
      });
    } catch (err) {
      setYamlMsg({
        ok: false,
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setYamlBusy(null);
    }
  };

  const profiles = profilesSnapshot?.profiles ?? [];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      {toast && (
        <div className={`banner ${toast.ok ? "banner-ok" : "banner-err"}`}>
          <span>{toast.text}</span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setToast(null)}
          >
            {tr("知道了", "Dismiss")}
          </button>
        </div>
      )}

      {/* Structured Import / Refresh Result Report Card */}
      {opReport && (
        <section
          className="bento-card"
          style={{
            borderColor:
              opReport.compat.hasAnyIssue ||
              (opReport.kind === "refresh" &&
                (opReport.diff?.newly_insecure_nodes.length ?? 0) > 0)
                ? "var(--accent-amber)"
                : "var(--accent-emerald)",
            display: "flex",
            flexDirection: "column",
            gap: 11,
          }}
        >
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 10,
              flexWrap: "wrap",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <strong style={{ fontSize: 15 }}>
                {opReport.kind === "import"
                  ? tr("订阅导入结果报告", "Subscription Import Report")
                  : tr(
                      `订阅更新完成：${opReport.profileName}`,
                      `Subscription Refreshed: ${opReport.profileName}`,
                    )}
              </strong>
              <span
                className={`badge ${
                  opReport.compat.hasAnyIssue ? "badge-amber" : "badge-emerald"
                }`}
              >
                {opReport.compat.hasAnyIssue
                  ? tr("含兼容性调整", "Sanitized / Partial")
                  : opReport.kind === "import"
                    ? tr("全部兼容", "Fully Compatible")
                    : tr("已同步", "Synced")}
              </span>
              {opReport.kind === "import" && (
                <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
                  {opReport.profileName}
                </span>
              )}
              {opReport.kind === "refresh" && opReport.auditGrade && (
                <span className="badge badge-emerald tabular">
                  {tr("安全评级 ", "Audit ")}
                  {opReport.auditGrade}
                  {opReport.auditScore != null ? ` (${opReport.auditScore}/100)` : ""}
                </span>
              )}
              {opReport.kind === "refresh" && opReport.manualCount > 0 && (
                <span className="badge badge-sky tabular">
                  🛡{" "}
                  {tr(
                    `已保留 ${opReport.manualCount} 个手动节点`,
                    `${opReport.manualCount} manual kept`,
                  )}
                </span>
              )}
            </div>

            <button
              type="button"
              className="bento-icon-action"
              onClick={() => setOpReport(null)}
              title={tr("关闭报告", "Close report")}
            >
              <CloseIcon size={15} />
            </button>
          </div>

          {opReport.kind === "import" && (
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))",
                gap: 10,
              }}
            >
              <div className="sub-pill-box">
                <div
                  className="tabular"
                  style={{
                    fontSize: 22,
                    fontWeight: 750,
                    color: "var(--accent-emerald)",
                  }}
                >
                  {opReport.addedNodes}
                </div>
                <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                  {tr("成功导入可用节点", "Compatible Nodes Imported")}
                </div>
              </div>

              <div className="sub-pill-box">
                <div className="tabular" style={{ fontSize: 22, fontWeight: 750 }}>
                  {opReport.skippedDuplicates}
                </div>
                <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                  {tr("重复节点自动跳过", "Duplicates Skipped")}
                </div>
              </div>

              <div className="sub-pill-box">
                <div
                  className="tabular"
                  style={{
                    fontSize: 22,
                    fontWeight: 750,
                    color:
                      opReport.compat.skippedTotal > 0
                        ? "var(--accent-amber)"
                        : "var(--text-primary)",
                  }}
                >
                  {opReport.compat.skippedTotal}
                </div>
                <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                  {tr("暂不支持已忽略", "Unsupported Skipped")}
                </div>
              </div>
            </div>
          )}

          {opReport.kind === "refresh" &&
            (opReport.diff ? (
              <div
                className="sub-pill-box"
                style={{
                  fontSize: 12.5,
                  display: "flex",
                  flexDirection: "column",
                  gap: 4,
                }}
              >
                <div className="tabular">
                  {tr(
                    `当前共 ${opReport.proxyCount} 个可用节点 · 新增 +${opReport.diff.added_proxies.length} · 移除 -${opReport.diff.removed_proxies.length} · 参数变更 ${opReport.diff.changed_proxies.length} · 规则数 ${opReport.diff.rules_prev_count} → ${opReport.diff.rules_next_count}`,
                    `Total ${opReport.proxyCount} nodes · +${opReport.diff.added_proxies.length} added · -${opReport.diff.removed_proxies.length} removed · ${opReport.diff.changed_proxies.length} changed · Rules ${opReport.diff.rules_prev_count} → ${opReport.diff.rules_next_count}`,
                  )}
                </div>
                {opReport.diff.removed_proxies.length > 0 && (
                  <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                    {tr("本次下线节点：", "Removed nodes: ")}
                    {opReport.diff.removed_proxies.slice(0, 5).join("、")}
                    {opReport.diff.removed_proxies.length > 5 ? "…" : ""}
                  </div>
                )}
                {opReport.diff.newly_insecure_nodes.length > 0 && (
                  <div
                    style={{
                      fontSize: 12,
                      color: "var(--accent-amber)",
                      fontWeight: 600,
                    }}
                  >
                    ⚠{" "}
                    {tr(
                      `发现 ${opReport.diff.newly_insecure_nodes.length} 个开启跳过证书校验 (skip-cert-verify) 的风险节点：${opReport.diff.newly_insecure_nodes.slice(0, 3).join("、")}`,
                      `${opReport.diff.newly_insecure_nodes.length} node(s) enable skip-cert-verify: ${opReport.diff.newly_insecure_nodes.slice(0, 3).join(", ")}`,
                    )}
                  </div>
                )}
              </div>
            ) : (
              <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                {tr(
                  `订阅已同步最新内容，当前共 ${opReport.proxyCount} 个可用节点。`,
                  `Subscription synced — ${opReport.proxyCount} active nodes available.`,
                )}
              </div>
            ))}

          {/* Full Compatibility Breakdown (Import & Refresh) */}
          {opReport.compat.hasAnyIssue && (
            <div
              className="sub-pill-box"
              style={{
                display: "flex",
                flexDirection: "column",
                gap: 8,
                fontSize: 12.5,
                borderColor: "rgba(245, 158, 11, 0.35)",
              }}
            >
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 6,
                  flexWrap: "wrap",
                }}
              >
                <strong style={{ color: "var(--accent-amber)" }}>
                  ⚠ {tr("兼容性处理明细", "Compatibility Breakdown")}
                </strong>
                {opReport.compat.skippedTotal > 0 && (
                  <span className="badge badge-amber tabular">
                    {tr(
                      `跳过节点 ${opReport.compat.skippedTotal}`,
                      `Skipped Proxies ${opReport.compat.skippedTotal}`,
                    )}
                  </span>
                )}
                {opReport.compat.emptiedGroups.length > 0 && (
                  <span className="badge badge-amber tabular">
                    {tr(
                      `空分组 fail-closed ${opReport.compat.emptiedGroups.length}`,
                      `Emptied Groups ${opReport.compat.emptiedGroups.length}`,
                    )}
                  </span>
                )}
                {opReport.compat.rewrittenRules.length > 0 && (
                  <span className="badge badge-amber tabular">
                    {tr(
                      `重写规则 ${opReport.compat.rewrittenRules.length}`,
                      `Rewritten Rules ${opReport.compat.rewrittenRules.length}`,
                    )}
                  </span>
                )}
                {opReport.compat.filteredRuleCount > 0 && (
                  <span className="badge badge-amber tabular">
                    {tr(
                      `过滤规则 ${opReport.compat.filteredRuleCount}`,
                      `Filtered Rules ${opReport.compat.filteredRuleCount}`,
                    )}
                  </span>
                )}
                {opReport.compat.prunedProviders.length > 0 && (
                  <span className="badge badge-amber tabular">
                    {tr(
                      `移除规则集 ${opReport.compat.prunedProviders.length}`,
                      `Pruned Providers ${opReport.compat.prunedProviders.length}`,
                    )}
                  </span>
                )}
                {opReport.compat.downgradedGroups.length > 0 && (
                  <span className="badge badge-amber tabular">
                    {tr(
                      `降级分组 ${opReport.compat.downgradedGroups.length}`,
                      `Downgraded Groups ${opReport.compat.downgradedGroups.length}`,
                    )}
                  </span>
                )}
              </div>

              {opReport.compat.skippedTotal > 0 && (
                <div>
                  {tr(
                    `不兼容节点主要使用 ${opReport.compat.protocolsSummaryZh} 等暂未支持的协议或传输参数，其余可用节点与手动节点已安全保留。`,
                    `Skipped nodes primarily use ${opReport.compat.protocolsSummaryEn}. All compatible and manual nodes remain intact.`,
                  )}
                </div>
              )}

              {opReport.compat.matchOnlyFallbackTarget && (
                <div style={{ color: "var(--accent-amber)", fontWeight: 550 }}>
                  {opReport.compat.matchOnlyFallback
                    ? tr(
                        `⚠ 当前规则仅剩兜底规则 MATCH,${opReport.compat.matchOnlyFallbackTarget}（未包含分流规则），所有流量将经由「${opReport.compat.matchOnlyFallbackTarget}」转发。`,
                        `⚠ Only fallback rule MATCH,${opReport.compat.matchOnlyFallbackTarget} remains — all traffic routes via '${opReport.compat.matchOnlyFallbackTarget}' without split-tunneling.`,
                      )
                    : tr(
                        `⚠ 兜底规则 MATCH 目标已重定向至「${opReport.compat.matchOnlyFallbackTarget}」。`,
                        `⚠ Fallback MATCH target was redirected to '${opReport.compat.matchOnlyFallbackTarget}'.`,
                      )}
                </div>
              )}

              <div
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 5,
                  cursor: "pointer",
                  color: "var(--accent-blue)",
                  fontWeight: 600,
                  fontSize: 12,
                }}
                onClick={() => setShowSkippedDetail((v) => !v)}
              >
                {showSkippedDetail ? (
                  <ChevronDownIcon size={14} />
                ) : (
                  <ChevronRightIcon size={14} />
                )}
                <span>
                  {showSkippedDetail
                    ? tr("收起兼容性原因明细", "Hide compatibility details")
                    : tr("查看完整兼容性明细", "View full compatibility details")}
                </span>
              </div>

              {showSkippedDetail && (
                <div
                  style={{
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                    marginTop: 2,
                  }}
                >
                  {opReport.compat.skippedGroups.map((g) => (
                    <div
                      key={`skip-${g.protocol}`}
                      style={{ fontSize: 12, color: "var(--text-secondary)" }}
                    >
                      • <strong>{tr("跳过节点：", "Skipped Proxy: ")}</strong>
                      {g.label} × {g.count}
                      {g.sampleNames.length > 0
                        ? ` (${g.sampleNames.join(", ")}${g.count > g.sampleNames.length ? "…" : ""})`
                        : ""}
                      {g.sampleReason ? ` — ${g.sampleReason}` : ""}
                    </div>
                  ))}

                  {opReport.compat.emptiedGroups.map((eg, i) => (
                    <div
                      key={`emp-${eg.name}-${i}`}
                      style={{ fontSize: 12, color: "var(--text-secondary)" }}
                    >
                      • <strong>{tr("空分组保护：", "Emptied Group: ")}</strong>
                      {eg.name} → <code>{eg.fallback}</code> ({eg.reason}) — {eg.detail}
                    </div>
                  ))}

                  {opReport.compat.rewrittenRules.slice(0, 12).map((rr, i) => (
                    <div
                      key={`rw-${i}`}
                      style={{ fontSize: 12, color: "var(--text-secondary)" }}
                    >
                      • <strong>{tr("规则重写：", "Rewritten Rule: ")}</strong>
                      <code>{rr.original_rule}</code> ({rr.original_target} →{" "}
                      <code>{rr.rewritten_target}</code>)
                    </div>
                  ))}
                  {opReport.compat.rewrittenRules.length > 12 && (
                    <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                      …{" "}
                      {tr(
                        `其余 ${opReport.compat.rewrittenRules.length - 12} 条重写规则已省略`,
                        `${opReport.compat.rewrittenRules.length - 12} more rewritten rule(s) omitted`,
                      )}
                    </div>
                  )}

                  {opReport.compat.prunedProviders.map((pp, i) => (
                    <div
                      key={`rp-${pp.name}-${i}`}
                      style={{ fontSize: 12, color: "var(--text-secondary)" }}
                    >
                      • <strong>{tr("已移除规则集：", "Pruned Rule-Provider: ")}</strong>
                      {pp.name} (type={pp.provider_type}, format={pp.format}) — {pp.reason}
                    </div>
                  ))}

                  {opReport.compat.downgradedGroups.map((dg, i) => (
                    <div
                      key={`dg-${dg.name}-${i}`}
                      style={{ fontSize: 12, color: "var(--text-secondary)" }}
                    >
                      • <strong>{tr("分组类型降级：", "Downgraded Group: ")}</strong>
                      {dg.name} ({dg.original_type} → {dg.mapped_type}) — {dg.reason}
                    </div>
                  ))}

                  {opReport.compat.filteredRuleCount > 0 && (
                    <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                      • <strong>{tr("过滤不支持规则：", "Filtered Rules: ")}</strong>
                      {tr(
                        `共过滤 ${opReport.compat.filteredRuleCount} 条（保留 ${opReport.compat.keptRuleCount} / 总计 ${opReport.compat.inputRuleCount} 条）`,
                        `${opReport.compat.filteredRuleCount} filtered (${opReport.compat.keptRuleCount} kept of ${opReport.compat.inputRuleCount})`,
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {/* Top Quick-Import Card */}
      <section className="bento-card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
            flexWrap: "wrap",
          }}
        >
          <div>
            <div style={{ fontSize: 15.5, fontWeight: 650 }}>
              {tr("快速导入订阅或节点配置", "Quick Import Subscription or Nodes")}
            </div>
            <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 2 }}>
              {tr(
                "粘贴机场 https:// 订阅链接、节点分享链接或 YAML 即可一键导入启用，并自动生成兼容性报告",
                "Paste an https:// subscription URL, share links, or Clash YAML to import with a detailed compatibility report",
              )}
            </div>
          </div>

          <button
            type="button"
            className="btn btn-sm"
            disabled={busyId === "blank"}
            onClick={() => void handleCreateBlankProfile()}
          >
            <PlusIcon size={13} />
            <span>{tr("新建空白配置", "New Blank Profile")}</span>
          </button>
        </div>

        <form
          onSubmit={handleQuickImport}
          style={{
            display: "flex",
            gap: 9,
            alignItems: "center",
            flexWrap: "wrap",
          }}
        >
          <input
            className="input"
            style={{ width: 170, flex: "0 1 170px" }}
            placeholder={tr("配置名称（可选）", "Profile name (opt)")}
            value={profileName}
            onChange={(e) => setProfileName(e.target.value)}
          />

          <div
            style={{
              display: "flex",
              gap: 6,
              flex: "1 1 280px",
              minWidth: 0,
            }}
          >
            <input
              id="quick-import-profile-input"
              className="input"
              style={{ flex: 1 }}
              placeholder={tr(
                "粘贴 https:// 订阅地址 或 vless:// / ss:// / trojan:// 节点链接...",
                "Paste https:// subscription URL or share links...",
              )}
              value={importInput}
              onChange={(e) => setImportInput(e.target.value)}
            />
            <button
              type="button"
              className="btn"
              onClick={() => void handlePasteClipboard()}
            >
              {tr("粘贴", "Paste")}
            </button>
          </div>

          <select
            className="select"
            value={autoIntervalSecs}
            onChange={(e) => setAutoIntervalSecs(Number(e.target.value))}
            aria-label={tr("自动更新频率", "Auto-update interval")}
          >
            {INTERVAL_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {lang === "zh" ? opt.zh : opt.en}
              </option>
            ))}
          </select>

          <button
            type="submit"
            className="btn btn-primary"
            disabled={busyId === "import"}
          >
            {busyId === "import"
              ? tr("导入中...", "Importing...")
              : tr("导入并启用", "Import & Enable")}
          </button>
        </form>

        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
            flexWrap: "wrap",
          }}
        >
          <label
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 7,
              fontSize: 12,
              color: strictCompat
                ? "var(--accent-amber)"
                : "var(--text-secondary)",
              cursor: "pointer",
              userSelect: "none",
            }}
            title={tr(
              "开启后若订阅包含不支持的协议/规则/mrs规则集、空分组、重写规则或 relay 分组降级，将直接拒绝导入而不自动降级",
              "When enabled, rejects imports with unsupported protocols, pruned mrs/file rule-providers, filtered/rewritten rules, emptied groups, or relay downgrades instead of fail-closed sanitization",
            )}
          >
            <input
              type="checkbox"
              checked={strictCompat}
              onChange={(e) => setStrictCompat(e.target.checked)}
            />
            <span style={{ fontWeight: strictCompat ? 600 : 500 }}>
              {tr("严格兼容模式", "Strict Compatibility Mode")}
            </span>
            <span style={{ color: "var(--text-muted)", fontSize: 11.5 }}>
              {tr(
                "（存在任何不兼容项或降级时拒绝导入）",
                "(reject on any unsupported protocol, rule, provider, empty group, or relay downgrade)",
              )}
            </span>
          </label>
        </div>

        <div className="banner banner-ok" style={{ fontSize: 12, padding: "8px 13px" }}>
          <span>
            🛡{" "}
            {tr(
              "已启用手动节点保护与失败安全回滚：手动添加节点独立保存，订阅更新失败时自动保留上一份可用配置。",
              "Manual Node Protection & Fail-Safe Rollback: Manual nodes are preserved independently, and failed refreshes keep your previous working config.",
            )}
          </span>
        </div>
      </section>

      {/* Saved Profile Cards Grid */}
      {profiles.length === 0 ? (
        <section
          className="bento-card"
          style={{ padding: "32px 20px", textAlign: "center", color: "var(--text-muted)" }}
        >
          {tr(
            "暂无已保存的配置，请在上方输入订阅地址导入。",
            "No saved profiles yet — import a subscription URL above.",
          )}
        </section>
      ) : (
        <div className="profile-grid">
          {profiles.map((p) => {
            const isActive = p.id === profilesSnapshot?.active_profile_id;
            const isSub = p.kind === "subscription";
            const manualCount = p.manual_proxy_count ?? 0;
            const usedBytes =
              (p.userinfo?.upload_bytes ?? 0) +
              (p.userinfo?.download_bytes ?? 0);
            const totalBytes = p.userinfo?.total_bytes ?? 0;
            const usedPct =
              totalBytes > 0
                ? Math.min(100, Math.round((usedBytes / totalBytes) * 100))
                : 0;

            return (
              <div
                key={p.id}
                className={`profile-card ${isActive ? "active" : ""}`}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "flex-start",
                    justifyContent: "space-between",
                    gap: 8,
                  }}
                >
                  <div style={{ minWidth: 0 }}>
                    <div
                      style={{
                        fontSize: 15,
                        fontWeight: 650,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                      title={p.name}
                    >
                      {p.name}
                    </div>
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: 6,
                        marginTop: 4,
                        flexWrap: "wrap",
                      }}
                    >
                      <span className="badge badge-neutral">
                        {isSub
                          ? tr("订阅", "Subscription")
                          : tr("本地", "Local")}
                      </span>
                      <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                        {formatRelativeTime(p.last_updated_ms, lang)}
                      </span>
                    </div>
                  </div>

                  {isActive && (
                    <span className="badge badge-sky">
                      {tr("当前使用", "Active")}
                    </span>
                  )}
                </div>

                {/* Node counts, Manual Node Protection & Persistent Compatibility Warning Badge */}
                {(() => {
                  const skippedCnt = p.last_skipped_count ?? 0;
                  const emptiedCnt = p.last_emptied_group_count ?? 0;
                  const filteredCnt = p.last_filtered_rule_count ?? 0;
                  const prunedCnt = p.last_pruned_provider_count ?? 0;
                  const rewrittenCnt = p.last_rewritten_rule_count ?? 0;
                  const downgradedCnt = p.last_downgraded_group_count ?? 0;
                  const matchFallback = p.match_only_fallback_target?.trim() || null;
                  const hasCompatWarn =
                    skippedCnt > 0 ||
                    emptiedCnt > 0 ||
                    filteredCnt > 0 ||
                    prunedCnt > 0 ||
                    rewrittenCnt > 0 ||
                    downgradedCnt > 0 ||
                    Boolean(matchFallback);
                  const warnPartsZh: string[] = [];
                  const warnPartsEn: string[] = [];
                  if (skippedCnt > 0) {
                    warnPartsZh.push(`跳过 ${skippedCnt} 个不兼容节点`);
                    warnPartsEn.push(`${skippedCnt} skipped node(s)`);
                  }
                  if (emptiedCnt > 0) {
                    warnPartsZh.push(`${emptiedCnt} 个空分组已 fail-closed`);
                    warnPartsEn.push(`${emptiedCnt} emptied group(s) fail-closed`);
                  }
                  if (rewrittenCnt > 0) {
                    warnPartsZh.push(`${rewrittenCnt} 条规则目标已重写`);
                    warnPartsEn.push(`${rewrittenCnt} rule target(s) rewritten`);
                  }
                  if (filteredCnt > 0) {
                    warnPartsZh.push(`过滤 ${filteredCnt} 条不支持规则`);
                    warnPartsEn.push(`${filteredCnt} rule(s) filtered`);
                  }
                  if (prunedCnt > 0) {
                    warnPartsZh.push(`移除 ${prunedCnt} 个规则集`);
                    warnPartsEn.push(`${prunedCnt} rule-provider(s) pruned`);
                  }
                  if (downgradedCnt > 0) {
                    warnPartsZh.push(`${downgradedCnt} 个分组类型已降级`);
                    warnPartsEn.push(`${downgradedCnt} group(s) downgraded`);
                  }
                  if (matchFallback) {
                    warnPartsZh.push(`仅兜底规则 MATCH,${matchFallback}`);
                    warnPartsEn.push(`fallback-only MATCH,${matchFallback}`);
                  }
                  return (
                    <>
                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 8,
                          flexWrap: "wrap",
                        }}
                      >
                        <span
                          className="tabular"
                          style={{ fontSize: 12, color: "var(--text-secondary)" }}
                        >
                          {p.proxy_count} {tr("个节点", "nodes")} · {p.rule_count}{" "}
                          {tr("条规则", "rules")}
                        </span>

                        {manualCount > 0 && (
                          <span className="badge badge-emerald tabular">
                            🛡{" "}
                            {tr(
                              `已保护 ${manualCount} 个手动节点`,
                              `${manualCount} manual protected`,
                            )}
                          </span>
                        )}

                        {hasCompatWarn && (
                          <span
                            className="badge badge-amber tabular"
                            title={lang === "zh" ? warnPartsZh.join(" · ") : warnPartsEn.join(" · ")}
                          >
                            ⚠ {tr("兼容性提醒", "Compat Warning")}
                          </span>
                        )}
                      </div>

                      {hasCompatWarn && (
                        <div
                          className="sub-pill-box"
                          style={{
                            fontSize: 11.5,
                            color: "var(--accent-amber)",
                            borderColor: "rgba(245, 158, 11, 0.35)",
                            lineHeight: 1.45,
                          }}
                        >
                          ⚠{" "}
                          {lang === "zh"
                            ? warnPartsZh.join(" · ")
                            : warnPartsEn.join(" · ")}
                        </div>
                      )}
                    </>
                  );
                })()}

                {/* Subscription Traffic Usage */}
                {p.userinfo && (
                  <div
                    className="sub-pill-box"
                    style={{ display: "flex", flexDirection: "column", gap: 6 }}
                  >
                    <div
                      className="tabular"
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        fontSize: 11.5,
                        color: "var(--text-secondary)",
                      }}
                    >
                      <span>
                        {formatBytes(usedBytes)}
                        {totalBytes > 0 ? ` / ${formatBytes(totalBytes)}` : ""}
                      </span>
                      {p.userinfo.expire_unix_secs && (
                        <span>
                          {tr("到期 ", "Exp ")}
                          {new Date(
                            p.userinfo.expire_unix_secs * 1000,
                          ).toLocaleDateString()}
                        </span>
                      )}
                    </div>
                    {totalBytes > 0 && (
                      <div className="progress-track">
                        <div
                          className="progress-fill"
                          style={{ width: `${usedPct}%` }}
                        />
                      </div>
                    )}
                  </div>
                )}

                {/* Inline Auto-Update Selector for Subscription Profiles */}
                {isSub && (
                  <div
                    className="sub-pill-box"
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                    }}
                  >
                    <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                      {tr("自动更新频率", "Auto-update")}
                    </span>
                    <select
                      className="select"
                      style={{ padding: "4px 9px", fontSize: 12 }}
                      disabled={busyId === `interval:${p.id}`}
                      value={normalizeIntervalOption(p.auto_update_interval_secs)}
                      onChange={(e) =>
                        void handleUpdateAutoInterval(p, Number(e.target.value))
                      }
                    >
                      <option value={0}>
                        {tr("关闭自动更新", "Off (Manual)")}
                      </option>
                      <option value={3600}>{tr("每 1 小时", "Every 1h")}</option>
                      <option value={21600}>{tr("每 6 小时", "Every 6h")}</option>
                      <option value={43200}>
                        {tr("每 12 小时", "Every 12h")}
                      </option>
                      <option value={86400}>
                        {tr("每 24 小时", "Every 24h")}
                      </option>
                    </select>
                  </div>
                )}

                {p.last_error && (
                  <div style={{ fontSize: 11.5, color: "var(--accent-rose)" }}>
                    {tr("上次更新提示：", "Last update note: ")}
                    {p.last_error}
                  </div>
                )}

                {/* Action Buttons */}
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 7,
                    marginTop: "auto",
                    paddingTop: 4,
                    flexWrap: "wrap",
                  }}
                >
                  {!isActive && (
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={busyId === p.id}
                      onClick={() => void handleActivate(p)}
                    >
                      {tr("启用", "Activate")}
                    </button>
                  )}

                  {isSub && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busyId === `refresh:${p.id}`}
                      onClick={() => void handleRefresh(p)}
                    >
                      <RefreshIcon
                        size={13}
                        spinning={busyId === `refresh:${p.id}`}
                      />
                      <span>
                        {busyId === `refresh:${p.id}`
                          ? tr("更新中...", "Refreshing...")
                          : tr("立即更新", "Refresh")}
                      </span>
                    </button>
                  )}

                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busyId === `yaml:${p.id}`}
                    onClick={() => void handleOpenEditYaml(p)}
                  >
                    {tr("查看/编辑 YAML", "Edit YAML")}
                  </button>

                  {!isActive && p.kind !== "starter" && (
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      style={{ marginLeft: "auto" }}
                      disabled={busyId === `del:${p.id}`}
                      onClick={() => void handleDelete(p)}
                    >
                      {tr("删除", "Delete")}
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* YAML Editor Modal with Audit / Diff & Redacted Export Warning */}
      {yamlModalOpen && (
        <div
          className="modal-backdrop"
          onClick={() => {
            if (!yamlBusy) setYamlModalOpen(false);
          }}
        >
          <div
            className="modal-card"
            style={{ maxWidth: 740 }}
            onClick={(e) => e.stopPropagation()}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 8,
              }}
            >
              <div>
                <div style={{ fontSize: 16, fontWeight: 650 }}>
                  {tr(
                    `查看 / 编辑脱敏 YAML：${yamlTargetName}`,
                    `Edit Redacted YAML: ${yamlTargetName}`,
                  )}
                </div>
                <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                  {tr(
                    "密码与 UUID 已隐去为 ***REDACTED***：本机保存时自动还原未改动的原始密钥，但导出的脱敏 YAML 不可作为跨设备含密钥完整备份",
                    "Secrets are masked as ***REDACTED***: unchanged credentials auto-restore locally on save, but exported YAML is not a full credential backup",
                  )}
                </div>
              </div>
              <button
                type="button"
                className="bento-icon-action"
                onClick={() => {
                  if (!yamlBusy) setYamlModalOpen(false);
                }}
              >
                <CloseIcon size={15} />
              </button>
            </div>

            {yamlMsg && (
              <div className={`banner ${yamlMsg.ok ? "banner-ok" : "banner-err"}`}>
                <span>{yamlMsg.text}</span>
              </div>
            )}

            {diffSummary && (
              <div className="sub-pill-box" style={{ fontSize: 12 }}>
                <strong>{tr("变更预览：", "Diff Preview: ")}</strong>
                {tr(
                  `安全评分 ${diffSummary.score_before} → ${diffSummary.score_after} · 新增节点 ${diffSummary.added_proxies.length} · 移除节点 ${diffSummary.removed_proxies.length} · 规则数 ${diffSummary.rules_prev_count} → ${diffSummary.rules_next_count}`,
                  `Score ${diffSummary.score_before} → ${diffSummary.score_after} · +${diffSummary.added_proxies.length} / -${diffSummary.removed_proxies.length} proxies · Rules ${diffSummary.rules_prev_count} → ${diffSummary.rules_next_count}`,
                )}
              </div>
            )}

            {auditReport && auditReport.findings.length > 0 && (
              <div
                className="sub-pill-box"
                style={{
                  maxHeight: 120,
                  overflowY: "auto",
                  fontSize: 12,
                  display: "flex",
                  flexDirection: "column",
                  gap: 4,
                }}
              >
                {auditReport.findings.slice(0, 6).map((f, i) => (
                  <div key={`${f.code}-${i}`}>
                    <span className="badge badge-amber" style={{ marginRight: 6 }}>
                      {f.severity.toUpperCase()}
                    </span>
                    <strong>{f.title}:</strong> {f.detail}
                  </div>
                ))}
              </div>
            )}

            <textarea
              className="code-editor mono"
              rows={15}
              value={yamlText}
              onChange={(e) => setYamlText(e.target.value)}
            />

            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 8,
                flexWrap: "wrap",
              }}
            >
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="btn"
                  disabled={Boolean(yamlBusy)}
                  onClick={() => void handleAuditDraft()}
                >
                  {yamlBusy === "audit"
                    ? tr("检查中...", "Auditing...")
                    : tr("语法与安全检查", "Audit & Diff")}
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={Boolean(yamlBusy)}
                  onClick={handleDownloadRedactedYaml}
                >
                  {tr("导出脱敏 YAML", "Export Redacted YAML")}
                </button>
              </div>

              <div style={{ display: "flex", gap: 8 }}>
                <button
                  type="button"
                  className="btn"
                  disabled={Boolean(yamlBusy)}
                  onClick={() => setYamlModalOpen(false)}
                >
                  {tr("取消", "Cancel")}
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={Boolean(yamlBusy)}
                  onClick={() => void handleSaveYaml()}
                >
                  {yamlBusy === "save"
                    ? tr("保存中...", "Saving...")
                    : tr("保存并热重载", "Save & Reload")}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
