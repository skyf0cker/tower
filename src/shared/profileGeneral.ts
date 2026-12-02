import { parse as parseYaml, stringify as stringifyYaml } from "yaml";
import type {
  ProfileGeneralConfig,
  StashDnsEnhancedMode,
  StashLogLevel,
  StashMode,
  StashProfileConfig,
  SurgeLogLevel,
} from "./types";

export const SURGE_LOG_LEVELS: readonly SurgeLogLevel[] = ["verbose", "info", "notify", "warning"] as const;
export const STASH_MODES: readonly StashMode[] = ["rule", "global", "direct"] as const;
export const STASH_LOG_LEVELS: readonly StashLogLevel[] = ["silent", "error", "warning", "info", "debug"] as const;
export const STASH_DNS_ENHANCED_MODES: readonly StashDnsEnhancedMode[] = ["fake-ip", "redir-host"] as const;

export const TEST_TIMEOUT_MIN = 1;
export const TEST_TIMEOUT_MAX = 60;
export const MANAGED_INTERVAL_MIN = 60;
export const MANAGED_INTERVAL_MAX = 604800;
export const STASH_PORT_MIN = 1;
export const STASH_PORT_MAX = 65535;

export const RESERVED_STASH_TOP_KEYS = new Set(["proxies", "proxy-groups", "rule-providers", "rules"]);
const FORBIDDEN_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const SURGE_KEY_REGEX = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SINGLE_LINE_CONTROL_REGEX = /[\x00-\x1f\x7f]/;
const MULTI_LINE_CONTROL_REGEX = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;

const DEFAULT_STASH_CONFIG: StashProfileConfig = {
  mixed_port: 7890,
  allow_lan: true,
  mode: "rule",
  log_level: "info",
  dns_enable: true,
  dns_enhanced_mode: "fake-ip",
  dns_nameserver: [],
  dns_fake_ip_filter: [],
  override_yaml: "",
};

export const DEFAULT_PROFILE_GENERAL: ProfileGeneralConfig = {
  skip_proxy: "127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local",
  dns_server: "223.5.5.5, 119.29.29.29, system",
  encrypted_dns_server: "https://dns.alidns.com/dns-query",
  ipv6: true,
  loglevel: "notify",
  proxy_test_url: "http://cp.cloudflare.com/generate_204",
  internet_test_url: "http://connectivitycheck.platform.hicloud.com/generate_204",
  test_timeout: 3,
  managed_interval: 43200,
  surge_general_extra: "",
  stash: { ...DEFAULT_STASH_CONFIG, dns_nameserver: [], dns_fake_ip_filter: [] },
};

export function makeDefaultProfileGeneral(): ProfileGeneralConfig {
  return {
    ...DEFAULT_PROFILE_GENERAL,
    stash: {
      ...DEFAULT_STASH_CONFIG,
      dns_nameserver: [],
      dns_fake_ip_filter: [],
    },
  };
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasForbiddenProtoKey(value: unknown, depth = 0): boolean {
  if (depth > 20) return true;
  if (Array.isArray(value)) {
    return value.some((item) => hasForbiddenProtoKey(item, depth + 1));
  }
  if (value && typeof value === "object") {
    for (const key of Object.keys(value as Record<string, unknown>)) {
      if (FORBIDDEN_PROTO_KEYS.has(key)) return true;
      if (hasForbiddenProtoKey((value as Record<string, unknown>)[key], depth + 1)) return true;
    }
  }
  return false;
}

export function splitCommaEntries(raw: string): string[] {
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function parseListInput(
  raw: unknown,
  fieldName: string,
  options: { allowNewlines?: boolean; maxItems?: number; maxLength?: number } = {}
): { ok: true; items: string[] } | { ok: false; error: string } {
  const maxItems = options.maxItems ?? 256;
  const maxLength = options.maxLength ?? 8192;

  let items: string[];
  if (Array.isArray(raw)) {
    items = [];
    for (const entry of raw) {
      if (typeof entry !== "string") {
        return { ok: false, error: `${fieldName} 数组中的每一项都必须是字符串` };
      }
      if (SINGLE_LINE_CONTROL_REGEX.test(entry)) {
        return { ok: false, error: `${fieldName} 不允许包含换行符或控制字符` };
      }
      const trimmed = entry.trim();
      if (trimmed) items.push(trimmed);
    }
  } else if (typeof raw === "string") {
    if (raw.length > maxLength) {
      return { ok: false, error: `${fieldName} 长度超出限制（最多 ${maxLength} 字符）` };
    }
    if (options.allowNewlines) {
      if (MULTI_LINE_CONTROL_REGEX.test(raw)) {
        return { ok: false, error: `${fieldName} 包含非法控制字符` };
      }
      items = raw
        .split(/[\r\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
    } else {
      if (SINGLE_LINE_CONTROL_REGEX.test(raw)) {
        return { ok: false, error: `${fieldName} 不允许包含换行符或控制字符` };
      }
      items = splitCommaEntries(raw);
    }
  } else {
    return { ok: false, error: `${fieldName} 必须为逗号分隔字符串或字符串数组` };
  }

  if (items.length > maxItems) {
    return { ok: false, error: `${fieldName} 条目数超出上限（最多 ${maxItems} 项）` };
  }

  const deduped: string[] = [];
  for (const item of items) {
    if (SINGLE_LINE_CONTROL_REGEX.test(item)) {
      return { ok: false, error: `${fieldName} 不允许包含换行符或控制字符` };
    }
    if (!deduped.includes(item)) {
      deduped.push(item);
    }
  }

  const joined = deduped.join(", ");
  if (joined.length > maxLength) {
    return { ok: false, error: `${fieldName} 总长度超出限制（最多 ${maxLength} 字符）` };
  }

  return { ok: true, items: deduped };
}

function validateHttpUrl(raw: unknown, fieldName: string): { ok: true; value: string } | { ok: false; error: string } {
  if (typeof raw !== "string") {
    return { ok: false, error: `${fieldName} 必须是字符串` };
  }
  if (SINGLE_LINE_CONTROL_REGEX.test(raw)) {
    return { ok: false, error: `${fieldName} 不允许包含换行符或控制字符` };
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: `${fieldName} 不能为空` };
  }
  if (trimmed.length > 512) {
    return { ok: false, error: `${fieldName} 长度不能超过 512 字符` };
  }
  if (/[\s,]/.test(trimmed)) {
    return { ok: false, error: `${fieldName} 不能包含空格或逗号` };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: `${fieldName} 不是合法的 HTTP(S) URL` };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, error: `${fieldName} 仅支持 http:// 或 https:// 协议` };
  }
  return { ok: true, value: trimmed };
}

function validateIntegerInRange(
  raw: unknown,
  fieldName: string,
  min: number,
  max: number
): { ok: true; value: number } | { ok: false; error: string } {
  if (typeof raw !== "number" || !Number.isFinite(raw) || !Number.isInteger(raw)) {
    return { ok: false, error: `${fieldName} 必须是整数` };
  }
  if (raw < min || raw > max) {
    return { ok: false, error: `${fieldName} 必须在 ${min} ~ ${max} 之间` };
  }
  return { ok: true, value: raw };
}

export interface ParsedSurgeExtraLine {
  kind: "comment" | "kv";
  raw: string;
  key?: string;
  keyLower?: string;
  value?: string;
}

export function parseSurgeGeneralExtra(raw: string):
  | {
      ok: true;
      normalized: string;
      lines: ParsedSurgeExtraLine[];
      overrides: Map<string, { key: string; value: string }>;
    }
  | { ok: false; error: string } {
  if (raw.length > 16384) {
    return { ok: false, error: "surge_general_extra 长度超出限制（最多 16384 字符）" };
  }
  if (MULTI_LINE_CONTROL_REGEX.test(raw)) {
    return { ok: false, error: "surge_general_extra 包含非法控制字符" };
  }

  const lines: ParsedSurgeExtraLine[] = [];
  const overrides = new Map<string, { key: string; value: string }>();
  const normalizedLines: string[] = [];

  const rawLines = raw.split(/\r?\n/);
  for (let i = 0; i < rawLines.length; i++) {
    const lineNo = i + 1;
    const trimmed = rawLines[i].trim();
    if (!trimmed) {
      if (normalizedLines.length > 0) normalizedLines.push("");
      continue;
    }

    if (trimmed.startsWith("#!")) {
      return {
        ok: false,
        error: `surge_general_extra 第 ${lineNo} 行禁止使用 '#!' 指令行`,
      };
    }

    if (trimmed.startsWith("[")) {
      return {
        ok: false,
        error: `surge_general_extra 第 ${lineNo} 行禁止注入 [Section] 段落头`,
      };
    }

    if (trimmed.startsWith("#") || trimmed.startsWith("//") || trimmed.startsWith(";")) {
      lines.push({ kind: "comment", raw: trimmed });
      normalizedLines.push(trimmed);
      continue;
    }

    const eqIdx = trimmed.indexOf("=");
    if (eqIdx === -1) {
      return {
        ok: false,
        error: `surge_general_extra 第 ${lineNo} 行格式错误：必须为 'key = value' 形式`,
      };
    }

    const key = trimmed.slice(0, eqIdx).trim();
    const value = trimmed.slice(eqIdx + 1).trim();

    if (!SURGE_KEY_REGEX.test(key)) {
      return {
        ok: false,
        error: `surge_general_extra 第 ${lineNo} 行键名 '${key}' 不合法（仅允许字母、数字、点、下划线与连字符）`,
      };
    }

    if (!value) {
      return {
        ok: false,
        error: `surge_general_extra 第 ${lineNo} 行 '${key}' 的值不能为空`,
      };
    }

    const keyLower = key.toLowerCase();
    lines.push({ kind: "kv", raw: `${key} = ${value}`, key, keyLower, value });
    overrides.set(keyLower, { key, value });
    normalizedLines.push(`${key} = ${value}`);
  }

  while (normalizedLines.length > 0 && normalizedLines[normalizedLines.length - 1] === "") {
    normalizedLines.pop();
  }

  return {
    ok: true,
    normalized: normalizedLines.join("\n"),
    lines,
    overrides,
  };
}

export function parseStashOverrideYaml(raw: string):
  | { ok: true; normalized: string; data: Record<string, unknown> | null }
  | { ok: false; error: string } {
  if (raw.length > 16384) {
    return { ok: false, error: "stash.override_yaml 长度超出限制（最多 16384 字符）" };
  }
  if (MULTI_LINE_CONTROL_REGEX.test(raw)) {
    return { ok: false, error: "stash.override_yaml 包含非法控制字符" };
  }

  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: true, normalized: "", data: null };
  }

  let parsed: unknown;
  try {
    parsed = parseYaml(trimmed);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "YAML 语法错误";
    return { ok: false, error: `stash.override_yaml YAML 解析失败：${msg}` };
  }

  if (parsed === null || parsed === undefined) {
    return { ok: true, normalized: "", data: null };
  }

  if (!isPlainObject(parsed)) {
    return { ok: false, error: "stash.override_yaml 必须是顶层 YAML 键值对对象（Mapping）" };
  }

  if (hasForbiddenProtoKey(parsed)) {
    return { ok: false, error: "stash.override_yaml 包含非法原型链键名" };
  }

  for (const key of Object.keys(parsed)) {
    if (RESERVED_STASH_TOP_KEYS.has(key)) {
      return {
        ok: false,
        error: `stash.override_yaml 禁止覆盖受控字段 '${key}'（该段由节点池与策略规则引擎自动编译）`,
      };
    }
  }

  if ("dns" in parsed && parsed.dns !== undefined && !isPlainObject(parsed.dns)) {
    return { ok: false, error: "stash.override_yaml 中的 'dns' 字段必须是对象" };
  }

  return {
    ok: true,
    normalized: raw.replace(/\r\n/g, "\n").trim(),
    data: parsed,
  };
}

export function extractStashDnsNameservers(dnsServerRaw: string): string[] {
  const entries = splitCommaEntries(dnsServerRaw);
  const valid: string[] = [];
  for (const entry of entries) {
    const lower = entry.toLowerCase();
    // Filter out Surge-specific tokens unsupported by Stash / Clash.Meta
    if (lower === "system" || lower === "localhost" || lower === "doh") continue;
    if (SINGLE_LINE_CONTROL_REGEX.test(entry)) continue;
    if (!valid.includes(entry)) valid.push(entry);
  }
  return valid.length > 0 ? valid : ["223.5.5.5", "119.29.29.29"];
}

const IPV4_OR_CIDR_REGEX = /^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?$/;

export function extractStashFakeIpFilterFromSkipProxy(skipProxyRaw: string): string[] {
  const entries = splitCommaEntries(skipProxyRaw);
  const domains: string[] = [];
  for (const entry of entries) {
    if (SINGLE_LINE_CONTROL_REGEX.test(entry)) continue;
    // Skip IPv4 / IPv4 CIDR
    if (IPV4_OR_CIDR_REGEX.test(entry)) continue;
    // Skip IPv6 / IPv6 CIDR (contains colon)
    if (entry.includes(":")) continue;
    // Skip Surge-only directives like <local> or %...
    if (entry.startsWith("<") || entry.startsWith("%")) continue;
    if (!domains.includes(entry)) domains.push(entry);
  }
  return domains;
}

export function deepMergePlainObjects(
  base: Record<string, unknown>,
  override: Record<string, unknown>
): Record<string, unknown> {
  const result: Record<string, unknown> = { ...base };
  for (const [k, v] of Object.entries(override)) {
    if (FORBIDDEN_PROTO_KEYS.has(k)) continue;
    if (isPlainObject(v) && isPlainObject(result[k])) {
      result[k] = deepMergePlainObjects(result[k] as Record<string, unknown>, v);
    } else {
      result[k] = v;
    }
  }
  return result;
}

export interface ProfileGeneralPatchInput {
  skip_proxy?: unknown;
  skip_proxy_add?: unknown;
  skip_proxy_remove?: unknown;
  dns_server?: unknown;
  encrypted_dns_server?: unknown;
  ipv6?: unknown;
  loglevel?: unknown;
  proxy_test_url?: unknown;
  internet_test_url?: unknown;
  test_timeout?: unknown;
  managed_interval?: unknown;
  surge_general_extra?: unknown;
  stash?: unknown;
}

export function applyProfileGeneralPatch(
  base: ProfileGeneralConfig,
  patch: unknown
): { ok: true; value: ProfileGeneralConfig } | { ok: false; error: string } {
  if (!isPlainObject(patch)) {
    return { ok: false, error: "profile_general 必须是一个 JSON 对象" };
  }

  const p = patch as ProfileGeneralPatchInput;
  const next: ProfileGeneralConfig = {
    ...base,
    stash: {
      ...base.stash,
      dns_nameserver: [...base.stash.dns_nameserver],
      dns_fake_ip_filter: [...base.stash.dns_fake_ip_filter],
    },
  };

  if (p.skip_proxy !== undefined) {
    const parsed = parseListInput(p.skip_proxy, "profile_general.skip_proxy", { maxItems: 512, maxLength: 8192 });
    if (!parsed.ok) return parsed;
    next.skip_proxy = parsed.items.join(", ");
  }

  if (p.skip_proxy_add !== undefined) {
    const parsed = parseListInput(p.skip_proxy_add, "profile_general.skip_proxy_add", { maxItems: 256, maxLength: 4096 });
    if (!parsed.ok) return parsed;
    const merged = splitCommaEntries(next.skip_proxy);
    for (const item of parsed.items) {
      if (!merged.includes(item)) merged.push(item);
    }
    const joined = merged.join(", ");
    if (joined.length > 8192) {
      return { ok: false, error: "profile_general.skip_proxy 总长度超出限制（最多 8192 字符）" };
    }
    next.skip_proxy = joined;
  }

  if (p.skip_proxy_remove !== undefined) {
    const parsed = parseListInput(p.skip_proxy_remove, "profile_general.skip_proxy_remove", {
      maxItems: 256,
      maxLength: 4096,
    });
    if (!parsed.ok) return parsed;
    const removeSet = new Set(parsed.items);
    const remaining = splitCommaEntries(next.skip_proxy).filter((item) => !removeSet.has(item));
    next.skip_proxy = remaining.join(", ");
  }

  if (p.dns_server !== undefined) {
    const parsed = parseListInput(p.dns_server, "profile_general.dns_server", { maxItems: 64, maxLength: 2048 });
    if (!parsed.ok) return parsed;
    if (parsed.items.length === 0) {
      return { ok: false, error: "profile_general.dns_server 至少需要包含一个 DNS 服务器地址" };
    }
    next.dns_server = parsed.items.join(", ");
  }

  if (p.encrypted_dns_server !== undefined) {
    const parsed = parseListInput(p.encrypted_dns_server, "profile_general.encrypted_dns_server", {
      maxItems: 32,
      maxLength: 2048,
    });
    if (!parsed.ok) return parsed;
    next.encrypted_dns_server = parsed.items.join(", ");
  }

  if (p.ipv6 !== undefined) {
    if (typeof p.ipv6 !== "boolean") {
      return { ok: false, error: "profile_general.ipv6 必须是布尔值 (true/false)" };
    }
    next.ipv6 = p.ipv6;
  }

  if (p.loglevel !== undefined) {
    if (typeof p.loglevel !== "string" || !SURGE_LOG_LEVELS.includes(p.loglevel as SurgeLogLevel)) {
      return {
        ok: false,
        error: `profile_general.loglevel 必须是 ${SURGE_LOG_LEVELS.join(" / ")} 之一`,
      };
    }
    next.loglevel = p.loglevel as SurgeLogLevel;
  }

  if (p.proxy_test_url !== undefined) {
    const res = validateHttpUrl(p.proxy_test_url, "profile_general.proxy_test_url");
    if (!res.ok) return res;
    next.proxy_test_url = res.value;
  }

  if (p.internet_test_url !== undefined) {
    const res = validateHttpUrl(p.internet_test_url, "profile_general.internet_test_url");
    if (!res.ok) return res;
    next.internet_test_url = res.value;
  }

  if (p.test_timeout !== undefined) {
    const res = validateIntegerInRange(
      p.test_timeout,
      "profile_general.test_timeout",
      TEST_TIMEOUT_MIN,
      TEST_TIMEOUT_MAX
    );
    if (!res.ok) return res;
    next.test_timeout = res.value;
  }

  if (p.managed_interval !== undefined) {
    const res = validateIntegerInRange(
      p.managed_interval,
      "profile_general.managed_interval",
      MANAGED_INTERVAL_MIN,
      MANAGED_INTERVAL_MAX
    );
    if (!res.ok) return res;
    next.managed_interval = res.value;
  }

  if (p.surge_general_extra !== undefined) {
    let rawExtra: string;
    if (typeof p.surge_general_extra === "string") {
      rawExtra = p.surge_general_extra;
    } else if (Array.isArray(p.surge_general_extra)) {
      if (!p.surge_general_extra.every((line) => typeof line === "string")) {
        return { ok: false, error: "profile_general.surge_general_extra 数组每项必须是字符串" };
      }
      rawExtra = p.surge_general_extra.join("\n");
    } else {
      return { ok: false, error: "profile_general.surge_general_extra 必须是多行字符串或字符串数组" };
    }
    const parsedExtra = parseSurgeGeneralExtra(rawExtra);
    if (!parsedExtra.ok) return parsedExtra;
    next.surge_general_extra = parsedExtra.normalized;
  }

  if (p.stash !== undefined) {
    if (!isPlainObject(p.stash)) {
      return { ok: false, error: "profile_general.stash 必须是一个 JSON 对象" };
    }
    const s = p.stash;

    if (s.mixed_port !== undefined) {
      const res = validateIntegerInRange(
        s.mixed_port,
        "profile_general.stash.mixed_port",
        STASH_PORT_MIN,
        STASH_PORT_MAX
      );
      if (!res.ok) return res;
      next.stash.mixed_port = res.value;
    }

    if (s.allow_lan !== undefined) {
      if (typeof s.allow_lan !== "boolean") {
        return { ok: false, error: "profile_general.stash.allow_lan 必须是布尔值" };
      }
      next.stash.allow_lan = s.allow_lan;
    }

    if (s.mode !== undefined) {
      if (typeof s.mode !== "string" || !STASH_MODES.includes(s.mode as StashMode)) {
        return {
          ok: false,
          error: `profile_general.stash.mode 必须是 ${STASH_MODES.join(" / ")} 之一`,
        };
      }
      next.stash.mode = s.mode as StashMode;
    }

    if (s.log_level !== undefined) {
      if (typeof s.log_level !== "string" || !STASH_LOG_LEVELS.includes(s.log_level as StashLogLevel)) {
        return {
          ok: false,
          error: `profile_general.stash.log_level 必须是 ${STASH_LOG_LEVELS.join(" / ")} 之一`,
        };
      }
      next.stash.log_level = s.log_level as StashLogLevel;
    }

    if (s.dns_enable !== undefined) {
      if (typeof s.dns_enable !== "boolean") {
        return { ok: false, error: "profile_general.stash.dns_enable 必须是布尔值" };
      }
      next.stash.dns_enable = s.dns_enable;
    }

    if (s.dns_enhanced_mode !== undefined) {
      if (
        typeof s.dns_enhanced_mode !== "string" ||
        !STASH_DNS_ENHANCED_MODES.includes(s.dns_enhanced_mode as StashDnsEnhancedMode)
      ) {
        return {
          ok: false,
          error: `profile_general.stash.dns_enhanced_mode 必须是 ${STASH_DNS_ENHANCED_MODES.join(" / ")} 之一`,
        };
      }
      next.stash.dns_enhanced_mode = s.dns_enhanced_mode as StashDnsEnhancedMode;
    }

    if (s.dns_nameserver !== undefined) {
      const parsed = parseListInput(s.dns_nameserver, "profile_general.stash.dns_nameserver", {
        allowNewlines: true,
        maxItems: 64,
        maxLength: 2048,
      });
      if (!parsed.ok) return parsed;
      next.stash.dns_nameserver = parsed.items;
    }

    if (s.dns_fake_ip_filter !== undefined) {
      const parsed = parseListInput(s.dns_fake_ip_filter, "profile_general.stash.dns_fake_ip_filter", {
        allowNewlines: true,
        maxItems: 512,
        maxLength: 8192,
      });
      if (!parsed.ok) return parsed;
      next.stash.dns_fake_ip_filter = parsed.items;
    }

    const rawOverrideInput = s.override_yaml !== undefined ? s.override_yaml : s.override;
    if (rawOverrideInput !== undefined) {
      let yamlText: string;
      if (typeof rawOverrideInput === "string") {
        yamlText = rawOverrideInput;
      } else if (rawOverrideInput === null) {
        yamlText = "";
      } else if (isPlainObject(rawOverrideInput)) {
        if (hasForbiddenProtoKey(rawOverrideInput)) {
          return { ok: false, error: "profile_general.stash.override_yaml 包含非法原型链键名" };
        }
        yamlText = Object.keys(rawOverrideInput).length > 0 ? stringifyYaml(rawOverrideInput).trim() : "";
      } else {
        return { ok: false, error: "profile_general.stash.override_yaml 必须是 YAML 字符串或对象" };
      }

      const parsedYaml = parseStashOverrideYaml(yamlText);
      if (!parsedYaml.ok) return parsedYaml;
      next.stash.override_yaml = parsedYaml.normalized;
    }
  }

  return { ok: true, value: next };
}

/**
 * Safely hydrates persisted JSON from D1 settings table, falling back field-by-field to defaults
 * if missing, partial, or corrupted.
 */
export function hydrateProfileGeneral(raw: unknown): ProfileGeneralConfig {
  const defaults = makeDefaultProfileGeneral();
  if (!isPlainObject(raw)) return defaults;

  const result = { ...defaults, stash: { ...defaults.stash } };
  const candidateKeys: Array<keyof ProfileGeneralPatchInput> = [
    "skip_proxy",
    "dns_server",
    "encrypted_dns_server",
    "ipv6",
    "loglevel",
    "proxy_test_url",
    "internet_test_url",
    "test_timeout",
    "managed_interval",
    "surge_general_extra",
  ];

  for (const key of candidateKeys) {
    if (raw[key] !== undefined) {
      const applied = applyProfileGeneralPatch(result, { [key]: raw[key] });
      if (applied.ok) {
        Object.assign(result, applied.value);
      }
    }
  }

  if (isPlainObject(raw.stash)) {
    const stashKeys = [
      "mixed_port",
      "allow_lan",
      "mode",
      "log_level",
      "dns_enable",
      "dns_enhanced_mode",
      "dns_nameserver",
      "dns_fake_ip_filter",
      "override_yaml",
    ] as const;
    for (const sk of stashKeys) {
      if (raw.stash[sk] !== undefined) {
        const applied = applyProfileGeneralPatch(result, { stash: { [sk]: raw.stash[sk] } });
        if (applied.ok) {
          result.stash = applied.value.stash;
        }
      }
    }
  }

  return result;
}
