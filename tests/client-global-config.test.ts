import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { parse as parseYaml } from "yaml";
import {
  DEFAULT_PROFILE_GENERAL,
  applyProfileGeneralPatch,
  extractStashDnsNameservers,
  extractStashFakeIpFilterFromSkipProxy,
  extractStashHostsAndNameserverPolicy,
  formatHostsText,
  hydrateProfileGeneral,
  makeDefaultProfileGeneral,
  parseHostsText,
} from "../src/shared/profileGeneral";
import type { PolicyGroup, ProxyNode, RoutingRule, TowerSettings } from "../src/shared/types";
import { getSettings, saveSettings } from "../src/worker/db";
import { compileStashYaml, compileSurgeProfile } from "../src/worker/engine/compiler";
import worker from "../src/worker/index";
import { handleMcpPost } from "../src/worker/mcp";

/**
 * Lightweight in-memory D1 mock supporting the SQL queries executed by Tower's settings,
 * subscriptions, nodes, policy_groups, rules, and access_logs paths.
 */
function createMockD1() {
  const settingsMap = new Map<string, { value: string; updated_at: number }>();
  const accessLogs: Array<Record<string, unknown>> = [];

  class MockPreparedStatement {
    private params: unknown[] = [];
    constructor(private readonly sql: string) {}

    bind(...values: unknown[]) {
      this.params = values;
      return this;
    }

    async run() {
      const sql = this.sql.trim();
      if (/^INSERT OR REPLACE INTO settings/i.test(sql)) {
        if (sql.includes("'mcp_token'")) {
          const [value, updatedAt] = this.params;
          settingsMap.set("mcp_token", { value: String(value), updated_at: Number(updatedAt) });
        } else {
          const [key, value, updatedAt] = this.params;
          settingsMap.set(String(key), { value: String(value), updated_at: Number(updatedAt) });
        }
      } else if (/^DELETE FROM settings/i.test(sql)) {
        settingsMap.clear();
      } else if (/^INSERT INTO access_logs/i.test(sql)) {
        accessLogs.push({ params: this.params });
      }
      return { success: true, meta: {} };
    }

    async first<T = Record<string, unknown>>(): Promise<T | null> {
      const sql = this.sql.trim();
      if (/SELECT COUNT\(\*\) as cnt FROM settings/i.test(sql)) {
        return { cnt: settingsMap.size } as T;
      }
      return null;
    }

    async all<T = Record<string, unknown>>(): Promise<{ results: T[] }> {
      const sql = this.sql.trim();
      if (/SELECT key, value FROM settings/i.test(sql)) {
        const results = Array.from(settingsMap.entries()).map(([key, row]) => ({
          key,
          value: row.value,
        }));
        return { results: results as T[] };
      }
      return { results: [] };
    }
  }

  const db = {
    prepare(sql: string) {
      return new MockPreparedStatement(sql);
    },
    _settingsMap: settingsMap,
    _accessLogs: accessLogs,
  };

  return db as unknown as D1Database & {
    _settingsMap: typeof settingsMap;
    _accessLogs: typeof accessLogs;
  };
}

function makeBaseSettings(overrides: Partial<TowerSettings> = {}): TowerSettings {
  return {
    sub_token: "sub_test_token_123456",
    mcp_token: "mcp_test_token_123456",
    rename_template: "{REGION} · {LINE_TAG} · {INDEX:02}",
    exclude_regex: "/(剩余流量|套餐到期)/i",
    max_multiplier: 2.0,
    dedup_enabled: true,
    ua_guard_enabled: true,
    strict_client_ua: false,
    cron_interval_min: 30,
    last_full_sync_at: null,
    revision: 3,
    profile_general: makeDefaultProfileGeneral(),
    ...overrides,
  };
}

const SAMPLE_NODES: ProxyNode[] = [
  {
    id: "n1",
    sub_id: "sub_1",
    sub_name: "Demo",
    raw_name: "HK 01",
    normalized_name: "HK · Std · 01",
    region: "HK",
    line_tag: "Std",
    protocol: "Trojan",
    server: "hk.example.com",
    port: 443,
    cipher_or_param: "",
    raw_config: {
      clash_proxy: {
        name: "HK 01",
        type: "trojan",
        server: "hk.example.com",
        port: 443,
        password: "secret",
        sni: "hk.example.com",
      },
    },
    multiplier: 1,
    latency_ms: 42,
    fingerprint: "trojan:hk.example.com:443",
    merged_count: 0,
    status: "active",
    filter_reason: "",
    updated_at: 1700000000000,
  },
];

const SAMPLE_GROUPS: PolicyGroup[] = [
  {
    id: "pg_proxy",
    name: "Proxy",
    type: "select",
    filter_regex: "",
    interval_sec: 300,
    tolerance_ms: 20,
    fallback_groups: ["HK Auto", "DIRECT"],
    sort_order: 0,
  },
  {
    id: "pg_hk",
    name: "HK Auto",
    type: "url-test",
    filter_regex: "^HK",
    interval_sec: 300,
    tolerance_ms: 20,
    fallback_groups: [],
    sort_order: 1,
  },
];

const SAMPLE_RULES: RoutingRule[] = [
  {
    id: "r1",
    kind: "override",
    rule_type: "DOMAIN-SUFFIX",
    title: "OpenAI",
    payload: "openai.com",
    target_policy: "Proxy",
    rule_count: 1,
    no_resolve: false,
    sync_meta: "Local",
    enabled: true,
    priority: 10,
  },
  {
    id: "r2",
    kind: "ruleset",
    rule_type: "FINAL",
    title: "Final",
    payload: "dns-failed",
    target_policy: "Proxy",
    rule_count: 1,
    no_resolve: false,
    sync_meta: "Local",
    enabled: true,
    priority: 9999,
  },
];

describe("Compiler backward compatibility with default profile_general", () => {
  it("compiles Surge profile with exact legacy defaults", () => {
    const settings = makeBaseSettings();
    const out = compileSurgeProfile({
      origin: "https://tower.example.com",
      settings,
      nodes: SAMPLE_NODES,
      groups: SAMPLE_GROUPS,
      rules: SAMPLE_RULES,
      target: "surge6",
      enableVless: true,
    });

    const lines = out.split("\n");
    assert.equal(
      lines[0],
      "#!MANAGED-CONFIG https://tower.example.com/sub/sub_test_token_123456?target=surge6 interval=43200 strict=false"
    );
    assert.equal(lines[1], "# Generated by Tower · Surge 6 (VLESS) · Revision v3");
    assert.deepEqual(lines.slice(3, 12), [
      "[General]",
      "loglevel = notify",
      "ipv6 = true",
      "dns-server = 223.5.5.5, 119.29.29.29, system",
      "encrypted-dns-server = https://dns.alidns.com/dns-query",
      "skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local",
      "proxy-test-url = http://cp.cloudflare.com/generate_204",
      "internet-test-url = http://connectivitycheck.platform.hicloud.com/generate_204",
      "test-timeout = 3",
    ]);
    assert.ok(
      out.includes("HK Auto = url-test, HK · Std · 01, url=http://cp.cloudflare.com/generate_204, interval=300, tolerance=20")
    );
    assert.equal(out.includes("[Host]"), false);
  });

  it("compiles Stash YAML with exact legacy defaults (no extra keys)", () => {
    const settings = makeBaseSettings();
    const yaml = compileStashYaml({
      origin: "https://tower.example.com",
      settings,
      nodes: SAMPLE_NODES,
      groups: SAMPLE_GROUPS,
      rules: SAMPLE_RULES,
    });

    const doc = parseYaml(yaml) as Record<string, unknown>;
    assert.equal(doc["mixed-port"], 7890);
    assert.equal(doc["allow-lan"], true);
    assert.equal(doc.mode, "rule");
    assert.equal(doc["log-level"], "info");
    assert.equal("ipv6" in doc, false);
    assert.equal("hosts" in doc, false);
    assert.equal(yaml.includes("hosts:"), false);
    assert.equal(yaml.includes("nameserver-policy:"), false);
    assert.deepEqual(doc.dns, {
      enable: true,
      "enhanced-mode": "fake-ip",
      nameserver: ["223.5.5.5", "119.29.29.29"],
    });
    const groups = doc["proxy-groups"] as Array<Record<string, unknown>>;
    const hkGroup = groups.find((g) => g.name === "HK Auto");
    assert.equal(hkGroup?.url, "http://cp.cloudflare.com/generate_204");
  });
});

describe("Compiler with customized profile_general, surge_general_extra, and Stash overrides", () => {
  it("applies all structured fields, deduplicates surge_general_extra overrides, and reuses proxy_test_url", () => {
    const patched = applyProfileGeneralPatch(makeDefaultProfileGeneral(), {
      skip_proxy: ["127.0.0.1", "10.0.0.0/8", "localhost", "*.corp.internal", "git.company.local"],
      dns_server: "1.1.1.1, 8.8.8.8, system",
      encrypted_dns_server: "https://cloudflare-dns.com/dns-query",
      ipv6: false,
      loglevel: "warning",
      proxy_test_url: "http://www.gstatic.com/generate_204",
      internet_test_url: "http://captive.apple.com/hotspot-detect.html",
      test_timeout: 7,
      managed_interval: 7200,
      surge_general_extra: [
        "# Custom Surge tuning",
        "loglevel = verbose",
        "allow-wifi-access = true",
        "http-listen = 0.0.0.0:6152",
        "allow-wifi-access = false",
      ].join("\n"),
    });
    assert.equal(patched.ok, true);
    if (!patched.ok) return;

    const out = compileSurgeProfile({
      origin: "https://tower.example.com",
      settings: makeBaseSettings({ profile_general: patched.value }),
      nodes: SAMPLE_NODES,
      groups: SAMPLE_GROUPS,
      rules: SAMPLE_RULES,
      target: "surge",
    });

    assert.ok(out.startsWith("#!MANAGED-CONFIG https://tower.example.com/sub/sub_test_token_123456?target=surge interval=7200 strict=false"));

    const generalBlock = out.split("[General]\n")[1].split("\n\n[Proxy]")[0].split("\n");
    // loglevel overridden in-place without duplication
    assert.equal(generalBlock.filter((l) => l.startsWith("loglevel =")).length, 1);
    assert.ok(generalBlock.includes("loglevel = verbose"));
    assert.ok(generalBlock.includes("ipv6 = false"));
    assert.ok(generalBlock.includes("dns-server = 1.1.1.1, 8.8.8.8, system"));
    assert.ok(generalBlock.includes("encrypted-dns-server = https://cloudflare-dns.com/dns-query"));
    assert.ok(generalBlock.includes("skip-proxy = 127.0.0.1, 10.0.0.0/8, localhost, *.corp.internal, git.company.local"));
    assert.ok(generalBlock.includes("proxy-test-url = http://www.gstatic.com/generate_204"));
    assert.ok(generalBlock.includes("internet-test-url = http://captive.apple.com/hotspot-detect.html"));
    assert.ok(generalBlock.includes("test-timeout = 7"));
    assert.ok(generalBlock.includes("# Custom Surge tuning"));
    assert.ok(generalBlock.includes("http-listen = 0.0.0.0:6152"));
    // duplicate allow-wifi-access deduplicated with last-win
    assert.equal(generalBlock.filter((l) => l.startsWith("allow-wifi-access =")).length, 1);
    assert.ok(generalBlock.includes("allow-wifi-access = false"));
    // Proxy Group reuses custom proxy_test_url
    assert.ok(out.includes("url=http://www.gstatic.com/generate_204"));
  });

  it("omits empty skip_proxy and encrypted_dns_server lines cleanly in Surge", () => {
    const patched = applyProfileGeneralPatch(makeDefaultProfileGeneral(), {
      skip_proxy: "",
      encrypted_dns_server: "",
    });
    assert.equal(patched.ok, true);
    if (!patched.ok) return;

    const out = compileSurgeProfile({
      origin: "https://tower.example.com",
      settings: makeBaseSettings({ profile_general: patched.value }),
      nodes: SAMPLE_NODES,
      groups: SAMPLE_GROUPS,
      rules: SAMPLE_RULES,
    });

    assert.equal(out.includes("skip-proxy ="), false);
    assert.equal(out.includes("encrypted-dns-server ="), false);
  });

  it("links dns_server (filtering Surge 'system'), custom skip_proxy domains -> fake-ip-filter, and deep-merges Stash override_yaml", () => {
    const patched = applyProfileGeneralPatch(makeDefaultProfileGeneral(), {
      skip_proxy: "127.0.0.1, 192.168.0.0/16, ::1, <local>, localhost, *.corp.internal",
      dns_server: "1.1.1.1, 8.8.8.8, system",
      ipv6: false,
      proxy_test_url: "https://cp.cloudflare.com/generate_204",
      stash: {
        mixed_port: 8890,
        allow_lan: false,
        mode: "global",
        log_level: "warning",
        dns_fake_ip_filter: ["*.lan"],
        override_yaml: [
          "external-controller: 127.0.0.1:9090",
          "dns:",
          "  default-nameserver:",
          "    - 223.5.5.5",
        ].join("\n"),
      },
    });
    assert.equal(patched.ok, true);
    if (!patched.ok) return;

    const yaml = compileStashYaml({
      origin: "https://tower.example.com",
      settings: makeBaseSettings({ profile_general: patched.value }),
      nodes: SAMPLE_NODES,
      groups: SAMPLE_GROUPS,
      rules: SAMPLE_RULES,
    });

    const doc = parseYaml(yaml) as Record<string, unknown>;
    assert.equal(doc["mixed-port"], 8890);
    assert.equal(doc["allow-lan"], false);
    assert.equal(doc.mode, "global");
    assert.equal(doc["log-level"], "warning");
    assert.equal(doc.ipv6, false);
    assert.equal(doc["external-controller"], "127.0.0.1:9090");

    const dns = doc.dns as Record<string, unknown>;
    assert.equal(dns.enable, true);
    assert.equal(dns["enhanced-mode"], "fake-ip");
    assert.equal(dns.ipv6, false);
    assert.deepEqual(dns.nameserver, ["1.1.1.1", "8.8.8.8"]);
    assert.deepEqual(dns["default-nameserver"], ["223.5.5.5"]);
    // IPv4, CIDR, IPv6, <local> filtered out; explicit *.lan + linked localhost & *.corp.internal included
    assert.deepEqual(dns["fake-ip-filter"], ["*.lan", "localhost", "*.corp.internal"]);

    const groups = doc["proxy-groups"] as Array<Record<string, unknown>>;
    const hkGroup = groups.find((g) => g.name === "HK Auto");
    assert.equal(hkGroup?.url, "https://cp.cloudflare.com/generate_204");
  });

  it("extract helpers filter Surge-only tokens cleanly", () => {
    assert.deepEqual(extractStashDnsNameservers("223.5.5.5, system, localhost, https://dns.alidns.com/dns-query"), [
      "223.5.5.5",
      "https://dns.alidns.com/dns-query",
    ]);
    assert.deepEqual(extractStashDnsNameservers("system"), ["223.5.5.5", "119.29.29.29"]);
    assert.deepEqual(
      extractStashFakeIpFilterFromSkipProxy("127.0.0.1, 10.0.0.0/8, fe80::/10, <local>, %en0, localhost, *.local"),
      ["localhost", "*.local"]
    );
  });
});

describe("Validation and injection protection", () => {
  it("rejects newline and control char injection in single-line fields", () => {
    const base = makeDefaultProfileGeneral();
    assert.equal(applyProfileGeneralPatch(base, { skip_proxy: "127.0.0.1\n[Rule]\nFINAL,DIRECT" }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { dns_server: "1.1.1.1\r\n8.8.8.8" }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { encrypted_dns_server: "https://dns.alidns.com/dns-query\0" }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { proxy_test_url: "http://a.com/204\nfoo=bar" }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { proxy_test_url: "http://a.com/204,interval=1" }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { internet_test_url: "javascript:alert(1)" }).ok, false);
  });

  it("rejects INI section injection and malformed lines in surge_general_extra", () => {
    const base = makeDefaultProfileGeneral();
    assert.equal(applyProfileGeneralPatch(base, { surge_general_extra: "[Rule]\nFINAL,DIRECT" }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { surge_general_extra: "#!include evil.conf" }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { surge_general_extra: "invalid line without equals" }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { surge_general_extra: "bad key = value" }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { surge_general_extra: "empty-val =   " }).ok, false);
  });

  it("validates numeric bounds and enums strictly", () => {
    const base = makeDefaultProfileGeneral();
    assert.equal(applyProfileGeneralPatch(base, { test_timeout: 0 }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { test_timeout: 61 }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { test_timeout: 2.5 }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { managed_interval: 59 }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { managed_interval: 604801 }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { loglevel: "debug" }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { ipv6: "true" }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { stash: { mixed_port: 0 } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { stash: { mixed_port: 70000 } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { stash: { mode: "proxy" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { stash: { log_level: "notify" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { stash: { dns_enhanced_mode: "invalid" } }).ok, false);
  });

  it("rejects invalid Stash override YAML, reserved sections, and prototype pollution", () => {
    const base = makeDefaultProfileGeneral();
    assert.equal(applyProfileGeneralPatch(base, { stash: { override_yaml: "foo: [unclosed" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { stash: { override_yaml: "- item1\n- item2" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { stash: { override_yaml: "proxies:\n  - name: evil" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { stash: { override_yaml: "rules:\n  - MATCH,DIRECT" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { stash: { override_yaml: "dns: invalid_string" } }).ok, false);
    assert.equal(
      applyProfileGeneralPatch(base, { stash: { override_yaml: "__proto__:\n  polluted: true" } }).ok,
      false
    );
  });

  it("hydrates corrupted or partial D1 profile_general gracefully back to defaults", () => {
    const hydrated = hydrateProfileGeneral({
      loglevel: "verbose",
      test_timeout: 9999, // invalid -> falls back to default 3
      stash: {
        mixed_port: 9999,
        mode: "invalid_mode", // invalid -> falls back to default "rule"
      },
    });
    assert.equal(hydrated.loglevel, "verbose");
    assert.equal(hydrated.test_timeout, DEFAULT_PROFILE_GENERAL.test_timeout);
    assert.equal(hydrated.stash.mixed_port, 9999);
    assert.equal(hydrated.stash.mode, DEFAULT_PROFILE_GENERAL.stash.mode);
    assert.equal(hydrated.skip_proxy, DEFAULT_PROFILE_GENERAL.skip_proxy);
  });
});

describe("D1 persistence and REST API (/api/settings & /sub/:token)", () => {
  it("falls back to defaults if D1 settings.profile_general contains invalid JSON", async () => {
    const db = createMockD1();
    await saveSettings(db, {});
    db._settingsMap.set("profile_general", { value: "{corrupted json", updated_at: Date.now() });

    const loaded = await getSettings(db);
    assert.deepEqual(loaded.profile_general, DEFAULT_PROFILE_GENERAL);
  });

  it("supports GET /api/settings, partial PUT /api/settings, 400 validation errors, reset, and immediate /sub delivery", async () => {
    const db = createMockD1();
    const env = { DB: db };

    // 1. GET /api/settings returns defaults
    const getRes1 = await worker.fetch(new Request("http://localhost:8787/api/settings"), env);
    assert.equal(getRes1.status, 200);
    const initial = (await getRes1.json()) as TowerSettings;
    assert.deepEqual(initial.profile_general, DEFAULT_PROFILE_GENERAL);

    // 2. PUT partial update: only skip_proxy_add + stash.mixed_port
    const putRes1 = await worker.fetch(
      new Request("http://localhost:8787/api/settings", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          profile_general: {
            skip_proxy_add: ["*.corp.internal", "100.64.0.0/10"],
            managed_interval: 14400,
            stash: { mixed_port: 7899 },
          },
        }),
      }),
      env
    );
    assert.equal(putRes1.status, 200);
    const snap1 = (await putRes1.json()) as { settings: TowerSettings; compiled_preview: { surge6: string; stash: string } };
    assert.ok(snap1.settings.profile_general.skip_proxy.includes("*.corp.internal"));
    assert.ok(snap1.settings.profile_general.skip_proxy.includes("127.0.0.1"));
    assert.equal(snap1.settings.profile_general.dns_server, DEFAULT_PROFILE_GENERAL.dns_server);
    assert.equal(snap1.settings.profile_general.stash.mixed_port, 7899);
    assert.equal(snap1.settings.profile_general.stash.mode, "rule");
    assert.ok(snap1.compiled_preview.surge6.includes("interval=14400"));
    assert.ok(snap1.compiled_preview.stash.includes("mixed-port: 7899"));

    // 3. Second partial PUT updating only loglevel must NOT wipe skip_proxy or stash.mixed_port
    const putRes2 = await worker.fetch(
      new Request("http://localhost:8787/api/settings", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          profile_general: {
            loglevel: "info",
            skip_proxy_remove: ["100.64.0.0/10"],
          },
          bump_revision: true,
        }),
      }),
      env
    );
    assert.equal(putRes2.status, 200);
    const snap2 = (await putRes2.json()) as { settings: TowerSettings };
    assert.equal(snap2.settings.profile_general.loglevel, "info");
    assert.ok(snap2.settings.profile_general.skip_proxy.includes("*.corp.internal"));
    assert.equal(snap2.settings.profile_general.skip_proxy.includes("100.64.0.0/10"), false);
    assert.equal(snap2.settings.profile_general.stash.mixed_port, 7899);
    assert.equal(snap2.settings.revision, initial.revision + 1);

    // 4. Invalid PUT returns 400 and does not overwrite persisted settings
    const badRes = await worker.fetch(
      new Request("http://localhost:8787/api/settings", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          profile_general: {
            surge_general_extra: "[Proxy]\nEvil = direct",
          },
        }),
      }),
      env
    );
    assert.equal(badRes.status, 400);
    const badJson = (await badRes.json()) as { error: string };
    assert.ok(badJson.error.includes("[Section]"));

    // 5. /sub/:token reflects updated config immediately (both Surge & Stash)
    const subRes = await worker.fetch(
      new Request(`http://localhost:8787/sub/${snap2.settings.sub_token}?target=surge6`, {
        headers: { "user-agent": "Surge Mac/6.12" },
      }),
      env
    );
    assert.equal(subRes.status, 200);
    assert.equal(subRes.headers.get("profile-update-interval"), "4"); // 14400 / 3600 = 4
    const subText = await subRes.text();
    assert.ok(subText.includes("loglevel = info"));
    assert.ok(subText.includes("*.corp.internal"));

    const subStashRes = await worker.fetch(
      new Request(`http://localhost:8787/sub/${snap2.settings.sub_token}?target=stash`, {
        headers: { "user-agent": "Stash/2.6.0" },
      }),
      env
    );
    assert.equal(subStashRes.status, 200);
    const subStashDoc = parseYaml(await subStashRes.text()) as Record<string, unknown>;
    assert.equal(subStashDoc["mixed-port"], 7899);
    assert.ok(
      ((subStashDoc.dns as Record<string, unknown>)["fake-ip-filter"] as string[]).includes("*.corp.internal")
    );

    // 6. Reset profile_general back to defaults while preserving revision & sub_token
    const resetRes = await worker.fetch(
      new Request("http://localhost:8787/api/settings", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ reset_profile_general: true }),
      }),
      env
    );
    assert.equal(resetRes.status, 200);
    const snapReset = (await resetRes.json()) as { settings: TowerSettings };
    assert.deepEqual(snapReset.settings.profile_general, DEFAULT_PROFILE_GENERAL);
    assert.equal(snapReset.settings.sub_token, snap2.settings.sub_token);
  });
});

describe("MCP tools (get_settings, get_platform_state, update_settings, compile_profile)", () => {
  async function callMcp(db: D1Database, method: string, params?: Record<string, unknown>) {
    const req = new Request("https://tower.example.com/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    const res = await handleMcpPost(req, { db, origin: "https://tower.example.com" });
    return (await res.json()) as {
      result?: {
        tools?: Array<{ name: string; inputSchema: { properties: Record<string, unknown> } }>;
        content?: Array<{ type: string; text: string }>;
        isError?: boolean;
      };
      error?: { code: number; message: string };
    };
  }

  it("exposes get_settings and profile_general schema in tools/list", async () => {
    const db = createMockD1();
    const listResp = await callMcp(db, "tools/list");
    const tools = listResp.result?.tools || [];
    const getSettingsTool = tools.find((t) => t.name === "get_settings");
    const updateSettingsTool = tools.find((t) => t.name === "update_settings");

    assert.ok(getSettingsTool, "get_settings tool must be registered");
    assert.ok(updateSettingsTool, "update_settings tool must be registered");
    assert.ok("profile_general" in updateSettingsTool.inputSchema.properties);
    assert.ok("reset_profile_general" in updateSettingsTool.inputSchema.properties);
  });

  it("reads and partially updates profile_general via MCP, rejects invalid values, and compiles updated profile", async () => {
    const db = createMockD1();
    await saveSettings(db, {});

    // 1. get_settings
    const readResp = await callMcp(db, "tools/call", { name: "get_settings", arguments: {} });
    assert.equal(readResp.result?.isError, undefined);
    const readData = JSON.parse(readResp.result!.content![0].text) as {
      settings: TowerSettings;
      defaults: { profile_general: typeof DEFAULT_PROFILE_GENERAL };
      effective_preview: { surge_general: string; stash_global: Record<string, unknown> };
    };
    assert.deepEqual(readData.settings.profile_general, DEFAULT_PROFILE_GENERAL);
    assert.ok(readData.effective_preview.surge_general.includes("skip-proxy ="));

    // 2. update_settings with skip_proxy_add + surge_general_extra + stash object override
    const updateResp1 = await callMcp(db, "tools/call", {
      name: "update_settings",
      arguments: {
        profile_general: {
          skip_proxy_add: ["*.intranet.example", "100.64.0.0/10"],
          proxy_test_url: "https://cp.cloudflare.com/generate_204",
          surge_general_extra: ["allow-wifi-access = true"],
          stash: {
            mixed_port: 7891,
            override_yaml: {
              "external-controller": "127.0.0.1:9090",
              dns: { "default-nameserver": ["119.29.29.29"] },
            },
          },
        },
      },
    });
    assert.equal(updateResp1.result?.isError, undefined);
    const updateData1 = JSON.parse(updateResp1.result!.content![0].text) as {
      settings: TowerSettings;
      profile_general_updated: boolean;
      effective_preview: { surge_general: string; stash_global: Record<string, unknown> };
    };
    assert.equal(updateData1.profile_general_updated, true);
    assert.ok(updateData1.settings.profile_general.skip_proxy.includes("*.intranet.example"));
    assert.equal(updateData1.settings.profile_general.stash.mixed_port, 7891);
    assert.ok(updateData1.effective_preview.surge_general.includes("allow-wifi-access = true"));
    assert.equal(updateData1.effective_preview.stash_global["external-controller"], "127.0.0.1:9090");

    // 3. Partial update only changing loglevel preserves all previous fields
    const updateResp2 = await callMcp(db, "tools/call", {
      name: "update_settings",
      arguments: {
        profile_general: { loglevel: "warning" },
      },
    });
    assert.equal(updateResp2.result?.isError, undefined);
    const updateData2 = JSON.parse(updateResp2.result!.content![0].text) as { settings: TowerSettings };
    assert.equal(updateData2.settings.profile_general.loglevel, "warning");
    assert.ok(updateData2.settings.profile_general.skip_proxy.includes("*.intranet.example"));
    assert.equal(updateData2.settings.profile_general.stash.mixed_port, 7891);

    // 4. Invalid MCP update returns isError=true without modifying stored settings
    const badMcpResp = await callMcp(db, "tools/call", {
      name: "update_settings",
      arguments: {
        profile_general: {
          test_timeout: 999,
        },
      },
    });
    assert.equal(badMcpResp.result?.isError, true);
    assert.ok(badMcpResp.result!.content![0].text.includes("test_timeout"));

    // 5. compile_profile immediately includes changes
    const compileSurge = await callMcp(db, "tools/call", {
      name: "compile_profile",
      arguments: { format: "surge6" },
    });
    const compiledSurgeData = JSON.parse(compileSurge.result!.content![0].text) as { content: string };
    assert.ok(compiledSurgeData.content.includes("loglevel = warning"));
    assert.ok(compiledSurgeData.content.includes("allow-wifi-access = true"));
    assert.ok(compiledSurgeData.content.includes("*.intranet.example"));

    const compileStash = await callMcp(db, "tools/call", {
      name: "compile_profile",
      arguments: { format: "stash" },
    });
    const compiledStashData = JSON.parse(compileStash.result!.content![0].text) as { content: string };
    const stashDoc = parseYaml(compiledStashData.content) as Record<string, unknown>;
    assert.equal(stashDoc["mixed-port"], 7891);
    assert.equal(stashDoc["external-controller"], "127.0.0.1:9090");
    assert.ok(
      ((stashDoc.dns as Record<string, unknown>)["fake-ip-filter"] as string[]).includes("*.intranet.example")
    );

    // 6. Reset via MCP reset_profile_general: true
    const resetResp = await callMcp(db, "tools/call", {
      name: "update_settings",
      arguments: { reset_profile_general: true },
    });
    assert.equal(resetResp.result?.isError, undefined);
    const resetData = JSON.parse(resetResp.result!.content![0].text) as { settings: TowerSettings };
    assert.deepEqual(resetData.settings.profile_general, DEFAULT_PROFILE_GENERAL);

    // 7. get_platform_state also includes profile_general
    const stateResp = await callMcp(db, "tools/call", { name: "get_platform_state", arguments: {} });
    const stateData = JSON.parse(stateResp.result!.content![0].text) as { settings: TowerSettings };
    assert.deepEqual(stateData.settings.profile_general, DEFAULT_PROFILE_GENERAL);
  });
});

describe("profile_general.hosts / Surge [Host] & Stash hosts / nameserver-policy", () => {
  it("compiles Surge [Host] section between [General] and [Proxy] for DNS servers and static IPs", () => {
    const patched = applyProfileGeneralPatch(makeDefaultProfileGeneral(), {
      hosts: {
        "*.byted.org": "server:10.1.0.2",
        "*.corp.internal": "server:10.1.0.2:53",
        "*.doh.internal": "server:https://dns.corp.internal/dns-query",
        "*.sys.local": "server:syslib",
        "router.lan": "192.168.1.1",
        "multi.lan": "10.0.0.1,10.0.0.2",
        "alias.lan": "localhost",
      },
    });
    assert.equal(patched.ok, true);
    if (!patched.ok) return;

    const out = compileSurgeProfile({
      origin: "https://tower.example.com",
      settings: makeBaseSettings({ profile_general: patched.value }),
      nodes: SAMPLE_NODES,
      groups: SAMPLE_GROUPS,
      rules: SAMPLE_RULES,
      target: "surge6",
      enableVless: true,
    });

    const generalIdx = out.indexOf("[General]");
    const hostIdx = out.indexOf("[Host]");
    const proxyIdx = out.indexOf("[Proxy]");
    assert.ok(generalIdx >= 0 && hostIdx > generalIdx && proxyIdx > hostIdx, "[Host] must appear between [General] and [Proxy]");

    const hostBlock = out.split("[Host]\n")[1].split("\n\n[Proxy]")[0].split("\n");
    assert.deepEqual(hostBlock, [
      "*.byted.org = server:10.1.0.2",
      "*.corp.internal = server:10.1.0.2:53",
      "*.doh.internal = server:https://dns.corp.internal/dns-query",
      "*.sys.local = server:syslib",
      "router.lan = 192.168.1.1",
      "multi.lan = 10.0.0.1, 10.0.0.2",
      "alias.lan = localhost",
    ]);
  });

  it("compiles Stash server:<dns> -> dns.nameserver-policy and static IPs -> top-level hosts, with override_yaml precedence", () => {
    const patched = applyProfileGeneralPatch(makeDefaultProfileGeneral(), {
      hosts: {
        "*.byted.org": "server:10.1.0.2",
        "*.port.org": "SERVER:10.1.0.3:53",
        "*.doh.org": "server:https://dns.corp.internal/dns-query",
        "*.syslib.local": "server:syslib",
        "*.system.local": "server:system",
        "router.lan": "192.168.1.1",
        "multi.lan": "10.0.0.1, 10.0.0.2",
        "ipv6.lan": "2001:db8::1",
        "alias.lan": "localhost",
      },
      stash: {
        override_yaml: [
          "hosts:",
          "  router.lan: 192.168.99.1",
          "  override-only.lan: 192.168.99.9",
          "dns:",
          "  nameserver-policy:",
          '    "*.byted.org": 10.9.9.9',
          '    "*.override.org": 10.8.8.8',
        ].join("\n"),
      },
    });
    assert.equal(patched.ok, true);
    if (!patched.ok) return;

    const yaml = compileStashYaml({
      origin: "https://tower.example.com",
      settings: makeBaseSettings({ profile_general: patched.value }),
      nodes: SAMPLE_NODES,
      groups: SAMPLE_GROUPS,
      rules: SAMPLE_RULES,
    });

    const doc = parseYaml(yaml) as Record<string, unknown>;
    assert.deepEqual(doc.hosts, {
      "router.lan": "192.168.99.1", // explicit override_yaml wins
      "multi.lan": ["10.0.0.1", "10.0.0.2"],
      "ipv6.lan": "2001:db8::1",
      "alias.lan": "localhost",
      "override-only.lan": "192.168.99.9",
    });

    const dns = doc.dns as Record<string, unknown>;
    assert.deepEqual(dns["nameserver-policy"], {
      "*.byted.org": "10.9.9.9", // explicit override_yaml wins
      "*.port.org": "10.1.0.3:53",
      "*.doh.org": "https://dns.corp.internal/dns-query",
      "*.syslib.local": "system", // syslib mapped to system
      "*.system.local": "system",
      "*.override.org": "10.8.8.8",
    });

    // Helper direct verification
    const extracted = extractStashHostsAndNameserverPolicy({
      "*.a.com": "server:10.1.0.2",
      "*.b.com": "server:syslib",
      "c.lan": "127.0.0.1",
    });
    assert.deepEqual(extracted.nameserverPolicy, { "*.a.com": "10.1.0.2", "*.b.com": "system" });
    assert.deepEqual(extracted.staticHosts, { "c.lan": "127.0.0.1" });
  });

  it("omits Stash hosts when only server:<dns> entries exist, and omits nameserver-policy when only static hosts exist", () => {
    const onlyServer = applyProfileGeneralPatch(makeDefaultProfileGeneral(), {
      hosts: { "*.byted.org": "server:10.1.0.2" },
    });
    assert.equal(onlyServer.ok, true);
    if (!onlyServer.ok) return;
    const yamlServer = compileStashYaml({
      origin: "https://tower.example.com",
      settings: makeBaseSettings({ profile_general: onlyServer.value }),
      nodes: SAMPLE_NODES,
      groups: SAMPLE_GROUPS,
      rules: SAMPLE_RULES,
    });
    const docServer = parseYaml(yamlServer) as Record<string, unknown>;
    assert.equal("hosts" in docServer, false);
    assert.deepEqual((docServer.dns as Record<string, unknown>)["nameserver-policy"], {
      "*.byted.org": "10.1.0.2",
    });

    const onlyStatic = applyProfileGeneralPatch(makeDefaultProfileGeneral(), {
      hosts: { "router.lan": "192.168.1.1" },
    });
    assert.equal(onlyStatic.ok, true);
    if (!onlyStatic.ok) return;
    const yamlStatic = compileStashYaml({
      origin: "https://tower.example.com",
      settings: makeBaseSettings({ profile_general: onlyStatic.value }),
      nodes: SAMPLE_NODES,
      groups: SAMPLE_GROUPS,
      rules: SAMPLE_RULES,
    });
    const docStatic = parseYaml(yamlStatic) as Record<string, unknown>;
    assert.deepEqual(docStatic.hosts, { "router.lan": "192.168.1.1" });
    assert.equal("nameserver-policy" in (docStatic.dns as Record<string, unknown>), false);
  });

  it("supports hosts, hosts_set, hosts_remove partial patches and rejects injection / prototype pollution", () => {
    const base = makeDefaultProfileGeneral();

    // Incremental hosts_set
    const s1 = applyProfileGeneralPatch(base, {
      hosts_set: { "*.byted.org": "server:10.1.0.2", "router.lan": "192.168.1.1" },
    });
    assert.equal(s1.ok, true);
    if (!s1.ok) return;
    assert.deepEqual(s1.value.hosts, {
      "*.byted.org": "server:10.1.0.2",
      "router.lan": "192.168.1.1",
    });

    // Upsert via hosts_set preserves other keys
    const s2 = applyProfileGeneralPatch(s1.value, {
      hosts_set: { "router.lan": "192.168.2.1", "nas.lan": "192.168.2.10" },
    });
    assert.equal(s2.ok, true);
    if (!s2.ok) return;
    assert.deepEqual(s2.value.hosts, {
      "*.byted.org": "server:10.1.0.2",
      "router.lan": "192.168.2.1",
      "nas.lan": "192.168.2.10",
    });

    // Delete via hosts_remove preserves other keys
    const s3 = applyProfileGeneralPatch(s2.value, {
      hosts_remove: ["router.lan", "nonexistent.lan"],
    });
    assert.equal(s3.ok, true);
    if (!s3.ok) return;
    assert.deepEqual(s3.value.hosts, {
      "*.byted.org": "server:10.1.0.2",
      "nas.lan": "192.168.2.10",
    });

    // Full replace via hosts: {} clears all
    const s4 = applyProfileGeneralPatch(s3.value, { hosts: {} });
    assert.equal(s4.ok, true);
    if (!s4.ok) return;
    assert.deepEqual(s4.value.hosts, {});

    // Injection & prototype pollution rejections
    assert.equal(applyProfileGeneralPatch(base, { hosts: "not-an-object" }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts: { "": "1.2.3.4" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts: { "bad key": "1.2.3.4" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts: { "a=b": "1.2.3.4" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts: { "[Rule]": "1.2.3.4" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts: { "a\nb": "1.2.3.4" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts: { "#comment": "1.2.3.4" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts: { constructor: "1.2.3.4" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts: { prototype: "1.2.3.4" } }).ok, false);
    assert.equal(
      applyProfileGeneralPatch(base, { hosts: JSON.parse('{"__proto__":"1.2.3.4"}') }).ok,
      false
    );
    assert.equal(
      applyProfileGeneralPatch(base, { hosts_set: JSON.parse('{"__proto__":"1.2.3.4"}') }).ok,
      false
    );
    assert.equal(applyProfileGeneralPatch(base, { hosts_remove: ["__proto__"] }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts_remove: "not-an-array" }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts: { "a.com": "" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts: { "a.com": "1.2.3.4\n[Rule]\nFINAL,DIRECT" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts: { "a.com": "[Rule]" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts: { "a.com": "1.2.3.4\0" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts: { "a.com": "server:" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts: { "a.com": "server:[Rule]" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts: { "a.com": "server:javascript:alert(1)" } }).ok, false);
    assert.equal(applyProfileGeneralPatch(base, { hosts: { "a.com": 12345 } }).ok, false);

    // parseHostsText / formatHostsText round-trip & injection protection
    const textParsed = parseHostsText(
      ["# Internal DNS", "*.byted.org = server:10.1.0.2", "", "router.lan = 192.168.1.1"].join("\n")
    );
    assert.equal(textParsed.ok, true);
    if (textParsed.ok) {
      assert.deepEqual(textParsed.hosts, {
        "*.byted.org": "server:10.1.0.2",
        "router.lan": "192.168.1.1",
      });
      assert.equal(
        formatHostsText(textParsed.hosts),
        "*.byted.org = server:10.1.0.2\nrouter.lan = 192.168.1.1"
      );
    }
    assert.equal(parseHostsText("[Rule]\nFINAL,DIRECT").ok, false);
    assert.equal(parseHostsText("missing-equals-sign").ok, false);

    // D1 hydration drops invalid entries while keeping valid ones and other fields
    const hydrated = hydrateProfileGeneral({
      loglevel: "info",
      hosts: {
        "*.byted.org": "server:10.1.0.2",
        "[Evil]": "1.2.3.4",
        "bad.val": "[Rule]",
      },
    });
    assert.equal(hydrated.loglevel, "info");
    assert.deepEqual(hydrated.hosts, { "*.byted.org": "server:10.1.0.2" });

    // Non-object hosts in D1 falls back to {}
    const hydratedCorrupt = hydrateProfileGeneral({ hosts: ["bad"] });
    assert.deepEqual(hydratedCorrupt.hosts, {});
  });

  it("supports REST /api/settings and /sub/:token for hosts, hosts_set, hosts_remove, validation 400, and reset", async () => {
    const db = createMockD1();
    const env = { DB: db };

    // Initial GET has hosts: {}
    const getRes = await worker.fetch(new Request("http://localhost:8787/api/settings"), env);
    assert.equal(getRes.status, 200);
    const initial = (await getRes.json()) as TowerSettings;
    assert.deepEqual(initial.profile_general.hosts, {});

    // PUT hosts_set
    const setRes = await worker.fetch(
      new Request("http://localhost:8787/api/settings", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          profile_general: {
            hosts_set: {
              "*.byted.org": "server:10.1.0.2",
              "router.lan": "192.168.1.1",
            },
          },
        }),
      }),
      env
    );
    assert.equal(setRes.status, 200);
    const snap1 = (await setRes.json()) as {
      settings: TowerSettings;
      compiled_preview: { surge6: string; stash: string };
    };
    assert.deepEqual(snap1.settings.profile_general.hosts, {
      "*.byted.org": "server:10.1.0.2",
      "router.lan": "192.168.1.1",
    });
    assert.ok(snap1.compiled_preview.surge6.includes("[Host]\n*.byted.org = server:10.1.0.2\nrouter.lan = 192.168.1.1"));
    const stashPreviewDoc = parseYaml(snap1.compiled_preview.stash) as Record<string, unknown>;
    assert.deepEqual(stashPreviewDoc.hosts, { "router.lan": "192.168.1.1" });
    assert.deepEqual((stashPreviewDoc.dns as Record<string, unknown>)["nameserver-policy"], {
      "*.byted.org": "10.1.0.2",
    });

    // PUT hosts_remove
    const remRes = await worker.fetch(
      new Request("http://localhost:8787/api/settings", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          profile_general: { hosts_remove: ["router.lan"] },
        }),
      }),
      env
    );
    assert.equal(remRes.status, 200);
    const snap2 = (await remRes.json()) as { settings: TowerSettings };
    assert.deepEqual(snap2.settings.profile_general.hosts, { "*.byted.org": "server:10.1.0.2" });

    // Invalid PUT returns 400 (prototype pollution via raw JSON)
    const badRes = await worker.fetch(
      new Request("http://localhost:8787/api/settings", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: '{"profile_general":{"hosts":{"__proto__":"1.2.3.4"}}}',
      }),
      env
    );
    assert.equal(badRes.status, 400);

    // /sub/:token reflects [Host] in Surge and nameserver-policy in Stash
    const subSurge = await worker.fetch(
      new Request(`http://localhost:8787/sub/${snap2.settings.sub_token}?target=surge6`, {
        headers: { "user-agent": "Surge Mac/6.12" },
      }),
      env
    );
    assert.equal(subSurge.status, 200);
    const surgeBody = await subSurge.text();
    assert.ok(surgeBody.includes("[Host]\n*.byted.org = server:10.1.0.2"));

    // Reset clears hosts back to {}
    const resetRes = await worker.fetch(
      new Request("http://localhost:8787/api/settings", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ reset_profile_general: true }),
      }),
      env
    );
    assert.equal(resetRes.status, 200);
    const snapReset = (await resetRes.json()) as {
      settings: TowerSettings;
      compiled_preview: { surge6: string; stash: string };
    };
    assert.deepEqual(snapReset.settings.profile_general.hosts, {});
    assert.equal(snapReset.compiled_preview.surge6.includes("[Host]"), false);
    assert.equal(snapReset.compiled_preview.stash.includes("nameserver-policy:"), false);
  });

  it("supports MCP get_settings, update_settings (hosts/hosts_set/hosts_remove/reset), and compile_profile", async () => {
    async function callMcp(db: D1Database, method: string, params?: Record<string, unknown>) {
      const req = new Request("https://tower.example.com/mcp", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      const res = await handleMcpPost(req, { db, origin: "https://tower.example.com" });
      return (await res.json()) as {
        result?: {
          tools?: Array<{
            name: string;
            inputSchema: {
              properties: {
                profile_general?: { properties: Record<string, { description?: string }> };
              };
            };
          }>;
          content?: Array<{ type: string; text: string }>;
          isError?: boolean;
        };
      };
    }

    const db = createMockD1();
    await saveSettings(db, {});

    // 1. Schema exposes hosts, hosts_set, hosts_remove with clear descriptions
    const listResp = await callMcp(db, "tools/list");
    const updateTool = listResp.result?.tools?.find((t) => t.name === "update_settings");
    const pgProps = updateTool?.inputSchema.properties.profile_general?.properties || {};
    assert.ok("hosts" in pgProps);
    assert.ok("hosts_set" in pgProps);
    assert.ok("hosts_remove" in pgProps);
    assert.ok(pgProps.hosts.description?.includes("server:"));

    // 2. update_settings with hosts_set
    const up1 = await callMcp(db, "tools/call", {
      name: "update_settings",
      arguments: {
        profile_general: {
          hosts_set: {
            "*.byted.org": "server:10.1.0.2",
            "router.lan": "192.168.1.1",
          },
        },
      },
    });
    assert.equal(up1.result?.isError, undefined);
    const up1Data = JSON.parse(up1.result!.content![0].text) as {
      settings: TowerSettings;
      effective_preview: {
        surge_host: string | null;
        stash_global: Record<string, unknown>;
        stash_global_yaml: string;
      };
    };
    assert.deepEqual(up1Data.settings.profile_general.hosts, {
      "*.byted.org": "server:10.1.0.2",
      "router.lan": "192.168.1.1",
    });
    assert.equal(up1Data.effective_preview.surge_host, "[Host]\n*.byted.org = server:10.1.0.2\nrouter.lan = 192.168.1.1");
    assert.deepEqual(up1Data.effective_preview.stash_global.hosts, { "router.lan": "192.168.1.1" });
    assert.deepEqual(
      (up1Data.effective_preview.stash_global.dns as Record<string, unknown>)["nameserver-policy"],
      { "*.byted.org": "10.1.0.2" }
    );
    assert.ok(up1Data.effective_preview.stash_global_yaml.includes("hosts:"));
    assert.ok(up1Data.effective_preview.stash_global_yaml.includes("nameserver-policy:"));

    // 3. get_settings with include_compiled_preview: true shows [Host] and Stash hosts/nameserver-policy
    const getResp = await callMcp(db, "tools/call", {
      name: "get_settings",
      arguments: { include_compiled_preview: true },
    });
    assert.equal(getResp.result?.isError, undefined);
    const getData = JSON.parse(getResp.result!.content![0].text) as {
      settings: TowerSettings;
      effective_preview: { surge_host: string | null; stash_global: Record<string, unknown>; stash_global_yaml: string };
    };
    assert.deepEqual(getData.settings.profile_general.hosts, {
      "*.byted.org": "server:10.1.0.2",
      "router.lan": "192.168.1.1",
    });
    assert.ok(getData.effective_preview.surge_host?.includes("[Host]"));
    assert.ok(getData.effective_preview.surge_host?.includes("*.byted.org = server:10.1.0.2"));
    assert.ok(getData.effective_preview.stash_global_yaml.includes("nameserver-policy:"));

    // 4. compile_profile immediately reflects [Host] in Surge and hosts/nameserver-policy in Stash
    const compiledSurge = await callMcp(db, "tools/call", {
      name: "compile_profile",
      arguments: { format: "surge6" },
    });
    const compiledSurgeData = JSON.parse(compiledSurge.result!.content![0].text) as { content: string };
    assert.ok(compiledSurgeData.content.includes("[Host]\n*.byted.org = server:10.1.0.2\nrouter.lan = 192.168.1.1"));

    const compiledStash = await callMcp(db, "tools/call", {
      name: "compile_profile",
      arguments: { format: "stash" },
    });
    const compiledStashData = JSON.parse(compiledStash.result!.content![0].text) as { content: string };
    const compiledStashDoc = parseYaml(compiledStashData.content) as Record<string, unknown>;
    assert.deepEqual(compiledStashDoc.hosts, { "router.lan": "192.168.1.1" });
    assert.deepEqual((compiledStashDoc.dns as Record<string, unknown>)["nameserver-policy"], {
      "*.byted.org": "10.1.0.2",
    });

    // 5. hosts_remove removes one entry without affecting others
    const up2 = await callMcp(db, "tools/call", {
      name: "update_settings",
      arguments: {
        profile_general: {
          hosts_remove: ["router.lan"],
        },
      },
    });
    assert.equal(up2.result?.isError, undefined);
    const up2Data = JSON.parse(up2.result!.content![0].text) as { settings: TowerSettings };
    assert.deepEqual(up2Data.settings.profile_general.hosts, { "*.byted.org": "server:10.1.0.2" });

    // 5. Invalid MCP input returns isError: true
    const badMcp = await callMcp(db, "tools/call", {
      name: "update_settings",
      arguments: {
        profile_general: {
          hosts_set: { "evil.com": "1.2.3.4\n[Rule]\nFINAL,DIRECT" },
        },
      },
    });
    assert.equal(badMcp.result?.isError, true);

    // 6. hosts full replace
    const up3 = await callMcp(db, "tools/call", {
      name: "update_settings",
      arguments: {
        profile_general: {
          hosts: { "only.lan": "10.0.0.5" },
        },
      },
    });
    assert.equal(up3.result?.isError, undefined);
    const up3Data = JSON.parse(up3.result!.content![0].text) as { settings: TowerSettings };
    assert.deepEqual(up3Data.settings.profile_general.hosts, { "only.lan": "10.0.0.5" });

    // 7. reset_profile_general clears hosts back to {} and surge_host to null
    const resetResp = await callMcp(db, "tools/call", {
      name: "update_settings",
      arguments: { reset_profile_general: true },
    });
    assert.equal(resetResp.result?.isError, undefined);
    const resetData = JSON.parse(resetResp.result!.content![0].text) as {
      settings: TowerSettings;
      effective_preview: { surge_host: string | null; stash_global: Record<string, unknown> };
    };
    assert.deepEqual(resetData.settings.profile_general.hosts, {});
    assert.equal(resetData.effective_preview.surge_host, null);
    assert.equal("hosts" in resetData.effective_preview.stash_global, false);
  });
});
