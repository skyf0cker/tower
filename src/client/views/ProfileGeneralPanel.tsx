import { useEffect, useMemo, useState } from "react";
import {
  MANAGED_INTERVAL_MAX,
  MANAGED_INTERVAL_MIN,
  STASH_DNS_ENHANCED_MODES,
  STASH_LOG_LEVELS,
  STASH_MODES,
  STASH_PORT_MAX,
  STASH_PORT_MIN,
  SURGE_LOG_LEVELS,
  TEST_TIMEOUT_MAX,
  TEST_TIMEOUT_MIN,
  applyProfileGeneralPatch,
  formatHostsText,
  isServerHostValue,
  makeDefaultProfileGeneral,
  parseHostsText,
  splitCommaEntries,
  validateHostKey,
  validateHostValue,
} from "../../shared/profileGeneral";
import type {
  DashboardSnapshot,
  ProfileGeneralConfig,
  StashDnsEnhancedMode,
  StashLogLevel,
  StashMode,
  SurgeLogLevel,
} from "../../shared/types";

interface Props {
  data: DashboardSnapshot;
  busy: boolean;
  onSaveProfileGeneral: (payload: {
    profile_general?: ProfileGeneralConfig;
    reset_profile_general?: boolean;
  }) => Promise<boolean>;
  onOpenFullPreview: () => void;
}

interface HostRow {
  id: string;
  key: string;
  value: string;
}

let hostRowCounter = 0;
function hostsRecordToRows(hosts: Record<string, string> | undefined): HostRow[] {
  return Object.entries(hosts || {}).map(([key, value]) => ({
    id: `host_row_${++hostRowCounter}`,
    key,
    value,
  }));
}

export function ProfileGeneralPanel({
  data,
  busy,
  onSaveProfileGeneral,
  onOpenFullPreview,
}: Props) {
  const persisted = data.settings.profile_general;

  const [skipProxy, setSkipProxy] = useState(persisted.skip_proxy);
  const [skipProxyRawMode, setSkipProxyRawMode] = useState(false);
  const [newSkipEntry, setNewSkipEntry] = useState("");

  const [hostRows, setHostRows] = useState<HostRow[]>(() => hostsRecordToRows(persisted.hosts));
  const [hostsRawMode, setHostsRawMode] = useState(false);
  const [hostsText, setHostsText] = useState(() => formatHostsText(persisted.hosts || {}));
  const [newHostKey, setNewHostKey] = useState("");
  const [newHostValue, setNewHostValue] = useState("");

  const [dnsServer, setDnsServer] = useState(persisted.dns_server);
  const [encryptedDnsServer, setEncryptedDnsServer] = useState(persisted.encrypted_dns_server);
  const [ipv6, setIpv6] = useState(persisted.ipv6);
  const [loglevel, setLoglevel] = useState<SurgeLogLevel>(persisted.loglevel);
  const [proxyTestUrl, setProxyTestUrl] = useState(persisted.proxy_test_url);
  const [internetTestUrl, setInternetTestUrl] = useState(persisted.internet_test_url);
  const [testTimeout, setTestTimeout] = useState(String(persisted.test_timeout));
  const [managedInterval, setManagedInterval] = useState(String(persisted.managed_interval));
  const [surgeGeneralExtra, setSurgeGeneralExtra] = useState(persisted.surge_general_extra);

  const [stashMixedPort, setStashMixedPort] = useState(String(persisted.stash.mixed_port));
  const [stashAllowLan, setStashAllowLan] = useState(persisted.stash.allow_lan);
  const [stashMode, setStashMode] = useState<StashMode>(persisted.stash.mode);
  const [stashLogLevel, setStashLogLevel] = useState<StashLogLevel>(persisted.stash.log_level);
  const [stashDnsEnable, setStashDnsEnable] = useState(persisted.stash.dns_enable);
  const [stashDnsEnhancedMode, setStashDnsEnhancedMode] = useState<StashDnsEnhancedMode>(
    persisted.stash.dns_enhanced_mode
  );
  const [stashDnsNameserverText, setStashDnsNameserverText] = useState(
    persisted.stash.dns_nameserver.join(", ")
  );
  const [stashDnsFakeIpFilterText, setStashDnsFakeIpFilterText] = useState(
    persisted.stash.dns_fake_ip_filter.join("\n")
  );
  const [stashOverrideYaml, setStashOverrideYaml] = useState(persisted.stash.override_yaml);

  const [previewLang, setPreviewLang] = useState<"surge6" | "surge" | "stash">("surge6");
  const [formError, setFormError] = useState<string | null>(null);

  useEffect(() => {
    setSkipProxy(persisted.skip_proxy);
    setHostRows(hostsRecordToRows(persisted.hosts));
    setHostsText(formatHostsText(persisted.hosts || {}));
    setNewHostKey("");
    setNewHostValue("");
    setDnsServer(persisted.dns_server);
    setEncryptedDnsServer(persisted.encrypted_dns_server);
    setIpv6(persisted.ipv6);
    setLoglevel(persisted.loglevel);
    setProxyTestUrl(persisted.proxy_test_url);
    setInternetTestUrl(persisted.internet_test_url);
    setTestTimeout(String(persisted.test_timeout));
    setManagedInterval(String(persisted.managed_interval));
    setSurgeGeneralExtra(persisted.surge_general_extra);
    setStashMixedPort(String(persisted.stash.mixed_port));
    setStashAllowLan(persisted.stash.allow_lan);
    setStashMode(persisted.stash.mode);
    setStashLogLevel(persisted.stash.log_level);
    setStashDnsEnable(persisted.stash.dns_enable);
    setStashDnsEnhancedMode(persisted.stash.dns_enhanced_mode);
    setStashDnsNameserverText(persisted.stash.dns_nameserver.join(", "));
    setStashDnsFakeIpFilterText(persisted.stash.dns_fake_ip_filter.join("\n"));
    setStashOverrideYaml(persisted.stash.override_yaml);
    setFormError(null);
  }, [persisted]);

  const skipProxyEntries = useMemo(() => splitCommaEntries(skipProxy), [skipProxy]);

  const activeHostCount = useMemo(() => {
    if (hostsRawMode) {
      const parsed = parseHostsText(hostsText);
      return parsed.ok ? Object.keys(parsed.hosts).length : hostRows.filter((r) => r.key.trim() || r.value.trim()).length;
    }
    return hostRows.filter((r) => r.key.trim() || r.value.trim()).length;
  }, [hostsRawMode, hostsText, hostRows]);

  const resolveDraftHosts = (): { ok: true; hosts: Record<string, string> } | { ok: false; error: string } => {
    if (hostsRawMode) {
      return parseHostsText(hostsText);
    }
    const result: Record<string, string> = {};
    for (const row of hostRows) {
      const k = row.key.trim();
      const v = row.value.trim();
      if (!k && !v) continue;
      if (!k || !v) {
        return { ok: false, error: "Hosts 映射中存在未填完整的行，请补全域名与目标值或删除该行" };
      }
      const keyRes = validateHostKey(row.key, "profile_general.hosts");
      if (!keyRes.ok) return keyRes;
      if (Object.prototype.hasOwnProperty.call(result, keyRes.key)) {
        return { ok: false, error: `Hosts 映射存在重复域名 '${keyRes.key}'，请合并或删除重复项` };
      }
      const valRes = validateHostValue(row.value, keyRes.key, "profile_general.hosts");
      if (!valRes.ok) return valRes;
      result[keyRes.key] = valRes.value;
    }
    return { ok: true, hosts: result };
  };

  const buildDraftPayload = (hostsMap: Record<string, string>) => {
    const parsedTimeout = Number(testTimeout);
    const parsedInterval = Number(managedInterval);
    const parsedPort = Number(stashMixedPort);
    const normalizedSkip = skipProxy
      .split(/[\r\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean)
      .join(", ");

    return {
      skip_proxy: normalizedSkip,
      dns_server: dnsServer,
      encrypted_dns_server: encryptedDnsServer,
      ipv6,
      loglevel,
      proxy_test_url: proxyTestUrl,
      internet_test_url: internetTestUrl,
      test_timeout: parsedTimeout,
      managed_interval: parsedInterval,
      hosts: hostsMap,
      surge_general_extra: surgeGeneralExtra,
      stash: {
        mixed_port: parsedPort,
        allow_lan: stashAllowLan,
        mode: stashMode,
        log_level: stashLogLevel,
        dns_enable: stashDnsEnable,
        dns_enhanced_mode: stashDnsEnhancedMode,
        dns_nameserver: stashDnsNameserverText,
        dns_fake_ip_filter: stashDnsFakeIpFilterText,
        override_yaml: stashOverrideYaml,
      },
    };
  };

  const isDirty = useMemo(() => {
    const normalizedSkip = skipProxy
      .split(/[\r\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean)
      .join(", ");
    const normalizedStashNs = stashDnsNameserverText
      .split(/[\r\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const normalizedStashFakeIp = stashDnsFakeIpFilterText
      .split(/[\r\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    const persistedHosts = persisted.hosts || {};
    const hostsChanged = hostsRawMode
      ? hostsText.replace(/\r\n/g, "\n").trim() !== formatHostsText(persistedHosts).trim()
      : JSON.stringify(
          hostRows
            .filter((r) => r.key.trim() || r.value.trim())
            .map((r) => [r.key.trim(), r.value.trim()])
        ) !== JSON.stringify(Object.entries(persistedHosts));

    return (
      normalizedSkip !== persisted.skip_proxy ||
      hostsChanged ||
      dnsServer.trim() !== persisted.dns_server ||
      encryptedDnsServer.trim() !== persisted.encrypted_dns_server ||
      ipv6 !== persisted.ipv6 ||
      loglevel !== persisted.loglevel ||
      proxyTestUrl.trim() !== persisted.proxy_test_url ||
      internetTestUrl.trim() !== persisted.internet_test_url ||
      Number(testTimeout) !== persisted.test_timeout ||
      Number(managedInterval) !== persisted.managed_interval ||
      surgeGeneralExtra.replace(/\r\n/g, "\n").trim() !== persisted.surge_general_extra ||
      Number(stashMixedPort) !== persisted.stash.mixed_port ||
      stashAllowLan !== persisted.stash.allow_lan ||
      stashMode !== persisted.stash.mode ||
      stashLogLevel !== persisted.stash.log_level ||
      stashDnsEnable !== persisted.stash.dns_enable ||
      stashDnsEnhancedMode !== persisted.stash.dns_enhanced_mode ||
      JSON.stringify(normalizedStashNs) !== JSON.stringify(persisted.stash.dns_nameserver) ||
      JSON.stringify(normalizedStashFakeIp) !== JSON.stringify(persisted.stash.dns_fake_ip_filter) ||
      stashOverrideYaml.replace(/\r\n/g, "\n").trim() !== persisted.stash.override_yaml
    );
  }, [
    skipProxy,
    hostsRawMode,
    hostsText,
    hostRows,
    dnsServer,
    encryptedDnsServer,
    ipv6,
    loglevel,
    proxyTestUrl,
    internetTestUrl,
    testTimeout,
    managedInterval,
    surgeGeneralExtra,
    stashMixedPort,
    stashAllowLan,
    stashMode,
    stashLogLevel,
    stashDnsEnable,
    stashDnsEnhancedMode,
    stashDnsNameserverText,
    stashDnsFakeIpFilterText,
    stashOverrideYaml,
    persisted,
  ]);

  const handleToggleHostsMode = () => {
    setFormError(null);
    if (!hostsRawMode) {
      const lines = hostRows
        .filter((r) => r.key.trim() || r.value.trim())
        .map((r) => `${r.key.trim()} = ${r.value.trim()}`);
      setHostsText(lines.join("\n"));
      setHostsRawMode(true);
    } else {
      const parsed = parseHostsText(hostsText);
      if (!parsed.ok) {
        setFormError(parsed.error);
        return;
      }
      setHostRows(hostsRecordToRows(parsed.hosts));
      setHostsRawMode(false);
    }
  };

  const handleAddHostRow = () => {
    const keyRes = validateHostKey(newHostKey, "Hosts 映射");
    if (!keyRes.ok) {
      setFormError(keyRes.error);
      return;
    }
    const valRes = validateHostValue(newHostValue, keyRes.key, "Hosts 映射");
    if (!valRes.ok) {
      setFormError(valRes.error);
      return;
    }
    setHostRows((prev) => {
      const existingIdx = prev.findIndex((r) => r.key.trim() === keyRes.key);
      if (existingIdx !== -1) {
        return prev.map((r, idx) => (idx === existingIdx ? { ...r, key: keyRes.key, value: valRes.value } : r));
      }
      return [...prev, { id: `host_row_${++hostRowCounter}`, key: keyRes.key, value: valRes.value }];
    });
    setNewHostKey("");
    setNewHostValue("");
    setFormError(null);
  };

  const handleUpdateHostRow = (id: string, field: "key" | "value", nextVal: string) => {
    setHostRows((prev) => prev.map((r) => (r.id === id ? { ...r, [field]: nextVal } : r)));
    setFormError(null);
  };

  const handleRemoveHostRow = (id: string) => {
    setHostRows((prev) => prev.filter((r) => r.id !== id));
    setFormError(null);
  };

  const handleAddSkipProxyEntry = () => {
    const incoming = newSkipEntry
      .split(/[\r\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (incoming.length === 0) return;
    const next = [...skipProxyEntries];
    for (const item of incoming) {
      if (!next.includes(item)) next.push(item);
    }
    setSkipProxy(next.join(", "));
    setNewSkipEntry("");
    setFormError(null);
  };

  const handleRemoveSkipProxyEntry = (entry: string) => {
    setSkipProxy(skipProxyEntries.filter((x) => x !== entry).join(", "));
    setFormError(null);
  };

  const handleSave = async () => {
    setFormError(null);
    const hostsRes = resolveDraftHosts();
    if (!hostsRes.ok) {
      setFormError(hostsRes.error);
      return;
    }
    const validation = applyProfileGeneralPatch(makeDefaultProfileGeneral(), buildDraftPayload(hostsRes.hosts));
    if (!validation.ok) {
      setFormError(validation.error);
      return;
    }
    await onSaveProfileGeneral({ profile_general: validation.value });
  };

  const handleResetDefaults = async () => {
    setFormError(null);
    await onSaveProfileGeneral({ reset_profile_general: true });
  };

  const intervalHoursLabel = useMemo(() => {
    const secs = Number(managedInterval);
    if (!Number.isFinite(secs) || secs <= 0) return "";
    if (secs >= 3600) return `≈ ${(secs / 3600).toFixed(1).replace(/\.0$/, "")} 小时`;
    return `≈ ${Math.round(secs / 60)} 分钟`;
  }, [managedInterval]);

  const previewText = useMemo(() => {
    const full =
      previewLang === "surge6"
        ? data.compiled_preview.surge6
        : previewLang === "surge"
          ? data.compiled_preview.surge
          : data.compiled_preview.stash;
    const lines = full.split("\n");
    if (previewLang === "stash") {
      const proxiesIdx = lines.findIndex((l) => l.startsWith("proxies:"));
      return proxiesIdx > 0 ? lines.slice(0, proxiesIdx).join("\n") : lines.slice(0, 48).join("\n");
    }
    const proxyIdx = lines.findIndex((l) => l.trim() === "[Proxy]");
    return proxyIdx > 0 ? lines.slice(0, proxyIdx).join("\n") : lines.slice(0, 48).join("\n");
  }, [data.compiled_preview, previewLang]);

  return (
    <div className="view-scroll-body">
      <div className="workspace-split">
        <div className="primary-column" style={{ gap: 20 }}>
          {/* Section Header & Actions */}
          <div className="section-header">
            <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <h2 className="section-title">客户端全局配置</h2>
              <span className={`badge ${isDirty ? "badge-warning" : "badge-success"}`}>
                {isDirty ? "有未保存更改" : "已同步至编译引擎"}
              </span>
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy}
                onClick={handleResetDefaults}
              >
                恢复默认
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={busy || !isDirty}
                onClick={handleSave}
              >
                {busy ? "保存中..." : "保存全局配置"}
              </button>
            </div>
          </div>

          {formError && <div className="error-banner">{formError}</div>}

          {/* Card 1: Structured High-Frequency Config */}
          <div className="surface-card" style={{ gap: 16 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
              <span style={{ fontSize: 14, fontWeight: 600 }}>通用与 Surge [General] 高频项</span>
              <span className="mono" style={{ fontSize: 11, color: "var(--color-muted)" }}>
                Surge 5 / Surge 6 / Stash 联动
              </span>
            </div>

            {/* skip-proxy editor */}
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span className="field-label">skip-proxy · 跳过代理列表</span>
                  <span className="badge mono">{skipProxyEntries.length} 项</span>
                </div>
                <button
                  type="button"
                  className="link-btn"
                  onClick={() => setSkipProxyRawMode((v) => !v)}
                >
                  {skipProxyRawMode ? "切换标签模式" : "切换文本编辑"}
                </button>
              </div>

              {skipProxyRawMode ? (
                <textarea
                  className="textarea mono"
                  rows={3}
                  style={{ fontSize: 12 }}
                  value={skipProxy}
                  onChange={(e) => {
                    setSkipProxy(e.target.value);
                    setFormError(null);
                  }}
                  placeholder="127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, localhost, *.local"
                />
              ) : (
                <>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                    {skipProxyEntries.length === 0 ? (
                      <span style={{ fontSize: 12, color: "var(--color-subtle)" }}>
                        当前为空（编译时将省略 skip-proxy 行）
                      </span>
                    ) : (
                      skipProxyEntries.map((entry) => (
                        <span key={entry} className="tag-chip mono">
                          <span>{entry}</span>
                          <button
                            type="button"
                            className="tag-chip-remove"
                            onClick={() => handleRemoveSkipProxyEntry(entry)}
                            title={`移除 ${entry}`}
                            aria-label={`移除 ${entry}`}
                          >
                            ×
                          </button>
                        </span>
                      ))
                    )}
                  </div>
                  <div style={{ display: "flex", gap: 6 }}>
                    <input
                      className="input mono"
                      style={{ fontSize: 12 }}
                      value={newSkipEntry}
                      onChange={(e) => setNewSkipEntry(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          handleAddSkipProxyEntry();
                        }
                      }}
                      placeholder="输入域名、IP 或 CIDR（支持逗号批量粘贴，如 *.corp.internal, 100.64.0.0/10）"
                    />
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={handleAddSkipProxyEntry}
                    >
                      + 添加
                    </button>
                  </div>
                </>
              )}
              <span className="field-hint">
                修改为非默认值后，其中的域名/通配符条目会自动同步至 Stash 的 dns.fake-ip-filter（IP 与 CIDR 自动跳过）。
              </span>
            </div>

            {/* DNS & Test URLs */}
            <div className="config-grid-2">
              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <span className="field-label">dns-server</span>
                <input
                  className="input mono"
                  style={{ fontSize: 12 }}
                  value={dnsServer}
                  onChange={(e) => {
                    setDnsServer(e.target.value);
                    setFormError(null);
                  }}
                  placeholder="223.5.5.5, 119.29.29.29, system"
                />
                <span className="field-hint">逗号分隔；Stash 未单独指定 nameserver 时自动继承并过滤 system。</span>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <span className="field-label">encrypted-dns-server</span>
                <input
                  className="input mono"
                  style={{ fontSize: 12 }}
                  value={encryptedDnsServer}
                  onChange={(e) => {
                    setEncryptedDnsServer(e.target.value);
                    setFormError(null);
                  }}
                  placeholder="https://dns.alidns.com/dns-query"
                />
                <span className="field-hint">DoH / DoT 地址，多个以逗号分隔，留空则省略。</span>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <span className="field-label">proxy-test-url</span>
                <input
                  className="input mono"
                  style={{ fontSize: 12 }}
                  value={proxyTestUrl}
                  onChange={(e) => {
                    setProxyTestUrl(e.target.value);
                    setFormError(null);
                  }}
                  placeholder="http://cp.cloudflare.com/generate_204"
                />
                <span className="field-hint">同时复用于 Surge 与 Stash 所有自动测速策略组的 url 参数。</span>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <span className="field-label">internet-test-url</span>
                <input
                  className="input mono"
                  style={{ fontSize: 12 }}
                  value={internetTestUrl}
                  onChange={(e) => {
                    setInternetTestUrl(e.target.value);
                    setFormError(null);
                  }}
                  placeholder="http://connectivitycheck.platform.hicloud.com/generate_204"
                />
                <span className="field-hint">Surge 互联网连通性探测地址（http/https）。</span>
              </div>
            </div>

            {/* Runtime Options */}
            <div className="config-grid-2" style={{ paddingTop: 10, borderTop: "1px solid var(--color-border)" }}>
              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <span className="field-label">loglevel · Surge 日志级别</span>
                <select
                  className="select mono"
                  style={{ fontSize: 12 }}
                  value={loglevel}
                  onChange={(e) => {
                    setLoglevel(e.target.value as SurgeLogLevel);
                    setFormError(null);
                  }}
                >
                  {SURGE_LOG_LEVELS.map((lv) => (
                    <option key={lv} value={lv}>
                      {lv}
                    </option>
                  ))}
                </select>
              </div>

              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, paddingTop: 16 }}>
                <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                  <span style={{ fontSize: 13, fontWeight: 500 }}>启用 IPv6</span>
                  <span className="field-hint">Surge ipv6 与 Stash IPv6 开关</span>
                </div>
                <button
                  type="button"
                  className={`switch ${ipv6 ? "on" : ""}`}
                  onClick={() => {
                    setIpv6((v) => !v);
                    setFormError(null);
                  }}
                  aria-label="切换 IPv6"
                >
                  <span className="switch-thumb" />
                </button>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <span className="field-label">
                  test-timeout（秒，{TEST_TIMEOUT_MIN}~{TEST_TIMEOUT_MAX}）
                </span>
                <input
                  type="number"
                  className="input mono"
                  style={{ fontSize: 12 }}
                  min={TEST_TIMEOUT_MIN}
                  max={TEST_TIMEOUT_MAX}
                  step={1}
                  value={testTimeout}
                  onChange={(e) => {
                    setTestTimeout(e.target.value);
                    setFormError(null);
                  }}
                />
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                  <span className="field-label">
                    managed-interval（秒，{MANAGED_INTERVAL_MIN}~{MANAGED_INTERVAL_MAX}）
                  </span>
                  {intervalHoursLabel && (
                    <span className="mono" style={{ fontSize: 11, color: "var(--color-primary)" }}>
                      {intervalHoursLabel}
                    </span>
                  )}
                </div>
                <input
                  type="number"
                  className="input mono"
                  style={{ fontSize: 12 }}
                  min={MANAGED_INTERVAL_MIN}
                  max={MANAGED_INTERVAL_MAX}
                  step={60}
                  value={managedInterval}
                  onChange={(e) => {
                    setManagedInterval(e.target.value);
                    setFormError(null);
                  }}
                />
              </div>
            </div>
          </div>

          {/* Card 2: [Host] / Domain Resolution & Intranet DNS Mapping */}
          <div className="surface-card" style={{ gap: 12 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 14, fontWeight: 600 }}>[Host] / 域名解析映射</span>
                <span className="badge mono">{activeHostCount} 条</span>
              </div>
              <button type="button" className="link-btn" onClick={handleToggleHostsMode}>
                {hostsRawMode ? "切换列表模式" : "切换文本编辑"}
              </button>
            </div>

            {hostsRawMode ? (
              <textarea
                className="textarea mono"
                rows={5}
                style={{ fontSize: 12, lineHeight: "18px" }}
                value={hostsText}
                onChange={(e) => {
                  setHostsText(e.target.value);
                  setFormError(null);
                }}
                placeholder={[
                  "# 每行一条：域名或通配符 = 目标 IP 或 server:<DNS>",
                  "*.byted.org = server:10.1.0.2",
                  "router.lan = 192.168.1.1",
                ].join("\n")}
              />
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {hostRows.length === 0 ? (
                  <span style={{ fontSize: 12, color: "var(--color-subtle)" }}>
                    当前为空（编译时将自动省略 Surge [Host] 段与 Stash hosts / dns.nameserver-policy）
                  </span>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    {hostRows.map((row) => {
                      const isDnsServer = isServerHostValue(row.value);
                      return (
                        <div key={row.id} className="host-entry-row">
                          <input
                            className="input mono"
                            style={{ fontSize: 12 }}
                            value={row.key}
                            onChange={(e) => handleUpdateHostRow(row.id, "key", e.target.value)}
                            placeholder="*.byted.org"
                            aria-label="域名或通配符"
                          />
                          <span className="mono" style={{ fontSize: 12, color: "var(--color-muted)", textAlign: "center" }}>
                            =
                          </span>
                          <input
                            className="input mono"
                            style={{ fontSize: 12 }}
                            value={row.value}
                            onChange={(e) => handleUpdateHostRow(row.id, "value", e.target.value)}
                            placeholder="server:10.1.0.2 或 192.168.1.1"
                            aria-label="目标 IP 或 DNS 服务器"
                          />
                          <span
                            className={`badge mono ${isDnsServer ? "badge-primary" : ""}`}
                            title={
                              isDnsServer
                                ? "Stash 将编译至 dns.nameserver-policy"
                                : "Stash 将编译至顶层 hosts"
                            }
                          >
                            {isDnsServer ? "DNS" : "HOST"}
                          </span>
                          <button
                            type="button"
                            className="btn btn-ghost-danger btn-sm"
                            onClick={() => handleRemoveHostRow(row.id)}
                            title={`删除 ${row.key || "该条目"}`}
                            aria-label={`删除 ${row.key || "该条目"}`}
                          >
                            ×
                          </button>
                        </div>
                      );
                    })}
                  </div>
                )}

                <div
                  className="host-add-row"
                  style={{ paddingTop: hostRows.length > 0 ? 8 : 2, borderTop: hostRows.length > 0 ? "1px dashed var(--color-border)" : "none" }}
                >
                  <input
                    className="input mono"
                    style={{ fontSize: 12 }}
                    value={newHostKey}
                    onChange={(e) => {
                      setNewHostKey(e.target.value);
                      setFormError(null);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        handleAddHostRow();
                      }
                    }}
                    placeholder="域名或通配符，如 *.byted.org"
                  />
                  <span className="mono" style={{ fontSize: 12, color: "var(--color-muted)", textAlign: "center" }}>
                    →
                  </span>
                  <input
                    className="input mono"
                    style={{ fontSize: 12 }}
                    value={newHostValue}
                    onChange={(e) => {
                      setNewHostValue(e.target.value);
                      setFormError(null);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        handleAddHostRow();
                      }
                    }}
                    placeholder="server:10.1.0.2 或 192.168.1.1"
                  />
                  <button type="button" className="btn btn-sm" onClick={handleAddHostRow}>
                    + 添加
                  </button>
                </div>
              </div>
            )}

            <span className="field-hint">
              支持内网 DNS 分流（如 *.byted.org → server:10.1.0.2、server:https://...、server:system / server:syslib）与静态 IP（支持逗号分隔多 IP）/主机名。Surge 输出至 [Host] 段；Stash 自动将 server:&lt;DNS&gt; 编译至 dns.nameserver-policy，其余编译至顶层 hosts。
            </span>
          </div>

          {/* Card 3: Surge [General] Custom Extra Lines */}
          <div className="surface-card" style={{ gap: 10 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
              <span style={{ fontSize: 14, fontWeight: 600 }}>Surge [General] 自定义追加 / 覆盖</span>
              <span className="mono" style={{ fontSize: 11, color: "var(--color-muted)" }}>
                INI key = value
              </span>
            </div>
            <textarea
              className="textarea mono"
              rows={5}
              style={{ fontSize: 12, lineHeight: "18px" }}
              value={surgeGeneralExtra}
              onChange={(e) => {
                setSurgeGeneralExtra(e.target.value);
                setFormError(null);
              }}
              placeholder={[
                "# 每行一条 Surge [General] 参数，同名 key 将覆盖上方结构化项并去重",
                "allow-wifi-access = true",
                "http-listen = 0.0.0.0:6152",
              ].join("\n")}
            />
            <span className="field-hint">
              允许添加注释与任意合法 key = value；安全校验将拦截 [Section] 段落头与 #! 指令注入。
            </span>
          </div>

          {/* Card 3: Stash / Clash.Meta Global & DNS Config */}
          <div className="surface-card" style={{ gap: 16 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
              <span style={{ fontSize: 14, fontWeight: 600 }}>Stash / Clash.Meta 顶层与 DNS 配置</span>
              <span className="mono" style={{ fontSize: 11, color: "var(--color-muted)" }}>
                YAML
              </span>
            </div>

            <div className="config-grid-2">
              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <span className="field-label">
                  mixed-port（{STASH_PORT_MIN}~{STASH_PORT_MAX}）
                </span>
                <input
                  type="number"
                  className="input mono"
                  style={{ fontSize: 12 }}
                  min={STASH_PORT_MIN}
                  max={STASH_PORT_MAX}
                  step={1}
                  value={stashMixedPort}
                  onChange={(e) => {
                    setStashMixedPort(e.target.value);
                    setFormError(null);
                  }}
                />
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <span className="field-label">mode · 代理模式</span>
                <select
                  className="select mono"
                  style={{ fontSize: 12 }}
                  value={stashMode}
                  onChange={(e) => {
                    setStashMode(e.target.value as StashMode);
                    setFormError(null);
                  }}
                >
                  {STASH_MODES.map((m) => (
                    <option key={m} value={m}>
                      {m}
                    </option>
                  ))}
                </select>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <span className="field-label">log-level · Stash 日志级别</span>
                <select
                  className="select mono"
                  style={{ fontSize: 12 }}
                  value={stashLogLevel}
                  onChange={(e) => {
                    setStashLogLevel(e.target.value as StashLogLevel);
                    setFormError(null);
                  }}
                >
                  {STASH_LOG_LEVELS.map((lv) => (
                    <option key={lv} value={lv}>
                      {lv}
                    </option>
                  ))}
                </select>
              </div>

              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, paddingTop: 16 }}>
                <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                  <span style={{ fontSize: 13, fontWeight: 500 }}>allow-lan</span>
                  <span className="field-hint">允许局域网设备接入</span>
                </div>
                <button
                  type="button"
                  className={`switch ${stashAllowLan ? "on" : ""}`}
                  onClick={() => {
                    setStashAllowLan((v) => !v);
                    setFormError(null);
                  }}
                  aria-label="切换 allow-lan"
                >
                  <span className="switch-thumb" />
                </button>
              </div>
            </div>

            <div className="config-grid-2" style={{ paddingTop: 10, borderTop: "1px solid var(--color-border)" }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
                <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                  <span style={{ fontSize: 13, fontWeight: 500 }}>dns.enable</span>
                  <span className="field-hint">启用 Stash 内置 DNS 服务</span>
                </div>
                <button
                  type="button"
                  className={`switch ${stashDnsEnable ? "on" : ""}`}
                  onClick={() => {
                    setStashDnsEnable((v) => !v);
                    setFormError(null);
                  }}
                  aria-label="切换 dns.enable"
                >
                  <span className="switch-thumb" />
                </button>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <span className="field-label">dns.enhanced-mode</span>
                <select
                  className="select mono"
                  style={{ fontSize: 12 }}
                  value={stashDnsEnhancedMode}
                  onChange={(e) => {
                    setStashDnsEnhancedMode(e.target.value as StashDnsEnhancedMode);
                    setFormError(null);
                  }}
                >
                  {STASH_DNS_ENHANCED_MODES.map((m) => (
                    <option key={m} value={m}>
                      {m}
                    </option>
                  ))}
                </select>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <span className="field-label">dns.nameserver（可选覆盖）</span>
                <input
                  className="input mono"
                  style={{ fontSize: 12 }}
                  value={stashDnsNameserverText}
                  onChange={(e) => {
                    setStashDnsNameserverText(e.target.value);
                    setFormError(null);
                  }}
                  placeholder="留空自动继承上方 dns-server（自动过滤 system）"
                />
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <span className="field-label">dns.fake-ip-filter（可选显式列表）</span>
                <textarea
                  className="textarea mono"
                  rows={2}
                  style={{ fontSize: 12 }}
                  value={stashDnsFakeIpFilterText}
                  onChange={(e) => {
                    setStashDnsFakeIpFilterText(e.target.value);
                    setFormError(null);
                  }}
                  placeholder={"逗号或换行分隔，如:\n*.lan\ntime.*.com"}
                />
              </div>
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 6, paddingTop: 10, borderTop: "1px solid var(--color-border)" }}>
              <span className="field-label">Stash 自定义 YAML 覆盖（高级）</span>
              <textarea
                className="textarea mono"
                rows={5}
                style={{ fontSize: 12, lineHeight: "18px" }}
                value={stashOverrideYaml}
                onChange={(e) => {
                  setStashOverrideYaml(e.target.value);
                  setFormError(null);
                }}
                placeholder={[
                  "# 顶层 YAML 对象，dns 字段将与上方配置深度合并",
                  "external-controller: 127.0.0.1:9090",
                  "dns:",
                  "  default-nameserver:",
                  "    - 223.5.5.5",
                ].join("\n")}
              />
              <span className="field-hint">
                禁止覆盖 proxies / proxy-groups / rule-providers / rules 受控段；保存前自动校验 YAML 语法与结构。
              </span>
            </div>
          </div>
        </div>

        {/* Right Live Compiled Preview Rail */}
        <aside className="secondary-rail" style={{ width: 420, gap: 14 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <span style={{ fontSize: 15, fontWeight: 600 }}>全局段编译产物预览</span>
            <button type="button" className="link-btn" onClick={onOpenFullPreview}>
              完整预览与模拟 →
            </button>
          </div>

          <div className="segmented-control">
            <button
              type="button"
              className={`segmented-btn mono ${previewLang === "surge6" ? "active" : ""}`}
              onClick={() => setPreviewLang("surge6")}
            >
              Surge 6
            </button>
            <button
              type="button"
              className={`segmented-btn mono ${previewLang === "surge" ? "active" : ""}`}
              onClick={() => setPreviewLang("surge")}
            >
              Surge 5
            </button>
            <button
              type="button"
              className={`segmented-btn mono ${previewLang === "stash" ? "active" : ""}`}
              onClick={() => setPreviewLang("stash")}
            >
              Stash YAML
            </button>
          </div>

          {isDirty && (
            <div
              style={{
                padding: "8px 10px",
                borderRadius: 7,
                background: "var(--color-warning-soft)",
                border: "1px solid var(--color-warning-border)",
                color: "var(--color-warning)",
                fontSize: 12,
              }}
            >
              当前表单有未保存更改，点击「保存全局配置」后此处编译产物将立即刷新。
            </div>
          )}

          <pre className="code-preview" style={{ maxHeight: "calc(100vh - 280px)", fontSize: 11.5 }}>
            {previewText}
          </pre>
        </aside>
      </div>
    </div>
  );
}
