import fs from "node:fs";
import { fileURLToPath } from "node:url";
import {
  REQUIRED_CF_ACCESS_SECRETS,
  checkRemoteSecrets,
  defaultExecRunner,
  emitInitialBootstrapWarning,
  isInitialUnconfiguredDeploy,
  readJsoncFile,
  resolveFromCwd,
  resolveTargetOrigin,
} from "./deploy-guardrails-lib.mjs";

const ALLOWED_MCP_401_ERRORS = new Set(["MISSING_MCP_AUTH", "MISSING_MCP_TOKEN"]);

/**
 * Parse CLI arguments for `verify-deploy.mjs`.
 */
export function parseVerifyArgs(argv) {
  const args = {
    configPath: "wrangler.jsonc",
    origin: undefined,
    skipRemoteSecrets: false,
    timeoutMs: 10000,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === "--help" || token === "-h") {
      args.help = true;
    } else if (token === "--skip-remote-secrets") {
      args.skipRemoteSecrets = true;
    } else if (token === "--config") {
      const value = argv[++i];
      if (!value || value.startsWith("-")) {
        throw new Error("--config requires a file path");
      }
      args.configPath = value;
    } else if (token.startsWith("--config=")) {
      args.configPath = token.slice("--config=".length);
    } else if (token === "--origin") {
      const value = argv[++i];
      if (!value || value.startsWith("-")) {
        throw new Error("--origin requires a URL (e.g. https://tower.example.com)");
      }
      args.origin = value;
    } else if (token.startsWith("--origin=")) {
      args.origin = token.slice("--origin=".length);
    } else if (token === "--timeout-ms") {
      const value = Number(argv[++i]);
      if (!Number.isFinite(value) || value <= 0) {
        throw new Error("--timeout-ms must be a positive number");
      }
      args.timeoutMs = value;
    } else if (token.startsWith("--timeout-ms=")) {
      const value = Number(token.slice("--timeout-ms=".length));
      if (!Number.isFinite(value) || value <= 0) {
        throw new Error("--timeout-ms must be a positive number");
      }
      args.timeoutMs = value;
    } else {
      throw new Error(`Unknown argument: ${token}`);
    }
  }

  return args;
}

async function safeReadJson(resp) {
  const text = await resp.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/**
 * Verify latest deployed version bindings via Cloudflare Workers Versions API
 * (avoids the truncated 10-entry `wrangler deployments list` pitfall).
 */
export async function verifyVersionsApiBindings({
  accountId,
  apiToken,
  scriptName,
  allowInitialUnconfiguredDeploy = false,
  fetchImpl = globalThis.fetch,
  timeoutMs = 10000,
  logger = console,
} = {}) {
  if (!accountId || !apiToken) {
    return { ok: true, skipped: true };
  }
  if (!scriptName) {
    throw new Error("scriptName is required for Cloudflare Versions API verification");
  }

  const url = `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(accountId)}/workers/scripts/${encodeURIComponent(scriptName)}/versions?per_page=1`;
  let resp;
  try {
    resp = await fetchImpl(url, {
      method: "GET",
      headers: {
        authorization: `Bearer ${apiToken}`,
        accept: "application/json",
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    throw new Error(
      `Cloudflare Versions API request failed: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  const data = await safeReadJson(resp);
  if (!resp.ok || data?.success === false) {
    const apiErrs = Array.isArray(data?.errors)
      ? data.errors.map((e) => e?.message || JSON.stringify(e)).join("; ")
      : "";
    throw new Error(
      `Cloudflare Versions API returned HTTP ${resp.status}${apiErrs ? `: ${apiErrs}` : ""}`
    );
  }

  const items = Array.isArray(data?.result?.items)
    ? data.result.items
    : Array.isArray(data?.result)
      ? data.result
      : [];
  if (items.length === 0) {
    throw new Error(`Cloudflare Versions API returned no versions for Worker "${scriptName}"`);
  }

  const latest = items[0];
  const bindings = latest?.resources?.bindings;
  if (!Array.isArray(bindings)) {
    throw new Error(
      `Latest Worker version (${latest?.id || "unknown"}) is missing resources.bindings`
    );
  }

  const hasD1Db = bindings.some((b) => b && b.type === "d1" && b.name === "DB");
  if (!hasD1Db) {
    throw new Error(
      `Latest deployed version (${latest?.id || "unknown"}) is missing D1 binding "DB" (possible assets-only/empty-binding deploy!)`
    );
  }

  const presentSecrets = new Set(
    bindings
      .filter((b) => b && b.type === "secret_text" && typeof b.name === "string")
      .map((b) => b.name)
  );
  const missingSecrets = REQUIRED_CF_ACCESS_SECRETS.filter((name) => !presentSecrets.has(name));

  if (missingSecrets.length > 0) {
    if (allowInitialUnconfiguredDeploy) {
      emitInitialBootstrapWarning(logger, "Versions API binding check");
      return {
        ok: true,
        skipped: false,
        initialBootstrapBypass: true,
        versionId: latest?.id ?? null,
        hasD1Db: true,
        missingSecrets,
      };
    }
    throw new Error(
      `Latest deployed version (${latest?.id || "unknown"}) is missing secret_text binding(s): ${missingSecrets.join(", ")}`
    );
  }

  return {
    ok: true,
    skipped: false,
    versionId: latest?.id ?? null,
    hasD1Db: true,
    missingSecrets: [],
  };
}

/**
 * Run the three-path public smoke probe against the deployed origin.
 */
export async function probePublicEndpoints({
  origin,
  cfAccessClientId = "",
  cfAccessClientSecret = "",
  allowInitialUnconfiguredDeploy = false,
  fetchImpl = globalThis.fetch,
  timeoutMs = 10000,
  logger = console,
} = {}) {
  if (!origin) {
    throw new Error("origin is required for public endpoint smoke probes");
  }

  const base = new URL(origin).origin;

  // 1. GET /api/bootstrap
  const bootstrapHeaders = { accept: "application/json" };
  if (cfAccessClientId && cfAccessClientSecret) {
    bootstrapHeaders["CF-Access-Client-Id"] = cfAccessClientId;
    bootstrapHeaders["CF-Access-Client-Secret"] = cfAccessClientSecret;
  }

  let bootstrapResp;
  try {
    bootstrapResp = await fetchImpl(`${base}/api/bootstrap`, {
      method: "GET",
      headers: bootstrapHeaders,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    throw new Error(
      `GET /api/bootstrap network failure: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  if (bootstrapResp.status >= 500) {
    throw new Error(`GET /api/bootstrap failed with HTTP ${bootstrapResp.status}`);
  }

  let bootstrapMode;
  if (bootstrapResp.status === 403) {
    const body = await safeReadJson(bootstrapResp);
    if (body?.error === "UNCONFIGURED_CF_ACCESS") {
      if (allowInitialUnconfiguredDeploy) {
        emitInitialBootstrapWarning(logger, "GET /api/bootstrap probe (403 UNCONFIGURED_CF_ACCESS)");
        bootstrapMode = "unconfigured_initial_bypass";
      } else {
        throw new Error(
          `GET /api/bootstrap returned 403 UNCONFIGURED_CF_ACCESS — CF_ACCESS_TEAM_DOMAIN / CF_ACCESS_AUD are missing or unbound in production!`
        );
      }
    } else {
      throw new Error(
        `GET /api/bootstrap returned unexpected 403 (${body?.error || "no error code"})`
      );
    }
  } else if (bootstrapResp.status === 302) {
    const location = bootstrapResp.headers.get("location") || "";
    let redirectUrl;
    try {
      redirectUrl = new URL(location, base);
    } catch {
      throw new Error(`GET /api/bootstrap returned 302 with invalid Location header "${location}"`);
    }
    const redirectHost = redirectUrl.hostname.toLowerCase();
    if (!(redirectHost === "cloudflareaccess.com" || redirectHost.endsWith(".cloudflareaccess.com"))) {
      throw new Error(
        `GET /api/bootstrap returned 302 to "${location}", expected *.cloudflareaccess.com`
      );
    }
    bootstrapMode = "cf_access_redirect";
  } else if (bootstrapResp.status === 401) {
    const body = await safeReadJson(bootstrapResp);
    if (body?.error !== "MISSING_CF_ACCESS_JWT") {
      throw new Error(
        `GET /api/bootstrap returned 401 with error "${body?.error || "unknown"}", expected "MISSING_CF_ACCESS_JWT"`
      );
    }
    bootstrapMode = "missing_cf_access_jwt";
  } else if (bootstrapResp.status === 200) {
    const contentType = (bootstrapResp.headers.get("content-type") || "").toLowerCase();
    if (contentType.includes("text/html")) {
      throw new Error(
        `GET /api/bootstrap returned 200 text/html instead of API JSON (possible SPA assets-only fallback!)`
      );
    }
    bootstrapMode = "service_token_200";
  } else {
    throw new Error(`GET /api/bootstrap returned unexpected HTTP ${bootstrapResp.status}`);
  }

  // 2. GET /sub/__tower_deploy_probe__
  let subResp;
  try {
    subResp = await fetchImpl(`${base}/sub/__tower_deploy_probe__`, {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    throw new Error(
      `GET /sub/__tower_deploy_probe__ network failure: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  if (subResp.status === 302) {
    throw new Error(
      `GET /sub/__tower_deploy_probe__ returned 302 (Cloudflare Access Bypass for /sub/* is broken or missing)`
    );
  }
  if (subResp.status !== 404) {
    throw new Error(
      `GET /sub/__tower_deploy_probe__ returned HTTP ${subResp.status}, expected stealth 404`
    );
  }

  // 3. POST /mcp
  let mcpResp;
  try {
    mcpResp = await fetchImpl(`${base}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    throw new Error(`POST /mcp network failure: ${err instanceof Error ? err.message : String(err)}`);
  }

  if (mcpResp.status === 302) {
    throw new Error(
      `POST /mcp returned 302 (Cloudflare Access is intercepting /mcp; add a Bypass rule or use Service Token)`
    );
  }
  if (mcpResp.status >= 500) {
    throw new Error(`POST /mcp failed with HTTP ${mcpResp.status}`);
  }

  const mcpBody = await safeReadJson(mcpResp);
  if (mcpResp.status === 403) {
    throw new Error(
      `POST /mcp returned 403 (${mcpBody?.error || "UNCONFIGURED_MCP_AUTH"})`
    );
  }
  if (mcpResp.status !== 401) {
    throw new Error(`POST /mcp returned HTTP ${mcpResp.status}, expected 401`);
  }
  if (!ALLOWED_MCP_401_ERRORS.has(mcpBody?.error)) {
    throw new Error(
      `POST /mcp returned 401 with unexpected error "${mcpBody?.error || "unknown"}", expected MISSING_MCP_AUTH or MISSING_MCP_TOKEN`
    );
  }

  return {
    ok: true,
    origin: base,
    bootstrapStatus: bootstrapResp.status,
    bootstrapMode,
    subStatus: subResp.status,
    mcpStatus: mcpResp.status,
    mcpError: mcpBody.error,
  };
}

/**
 * Execute post-deploy verification: secret integrity, optional Versions API binding audit,
 * and three-path public smoke probes.
 */
export async function runVerifyDeploy(options = {}) {
  const {
    configPath = "wrangler.jsonc",
    origin: explicitOrigin,
    skipRemoteSecrets = false,
    allowInitialUnconfiguredDeploy = isInitialUnconfiguredDeploy(process.env),
    cloudflareApiToken = process.env.CLOUDFLARE_API_TOKEN || "",
    cloudflareAccountId = process.env.CLOUDFLARE_ACCOUNT_ID || "",
    cfAccessClientId = process.env.CF_ACCESS_CLIENT_ID || "",
    cfAccessClientSecret = process.env.CF_ACCESS_CLIENT_SECRET || "",
    cwd = process.cwd(),
    execRunner = defaultExecRunner,
    fetchImpl = globalThis.fetch,
    timeoutMs = 10000,
    logger = console,
  } = options;

  const resolvedConfigPath = resolveFromCwd(cwd, configPath);
  const config = readJsoncFile(resolvedConfigPath);
  const scriptName = typeof config?.name === "string" ? config.name.trim() : "";
  if (!scriptName) {
    throw new Error(`${configPath}: missing non-empty string "name"`);
  }

  const targetOrigin = resolveTargetOrigin(config, explicitOrigin);

  const secrets = checkRemoteSecrets({
    configPath,
    cwd,
    allowInitialUnconfiguredDeploy,
    skipRemoteSecrets,
    execRunner,
    logger,
  });

  const versionsApi = await verifyVersionsApiBindings({
    accountId: cloudflareAccountId,
    apiToken: cloudflareApiToken,
    scriptName,
    allowInitialUnconfiguredDeploy,
    fetchImpl,
    timeoutMs,
    logger,
  });

  const smoke = await probePublicEndpoints({
    origin: targetOrigin,
    cfAccessClientId,
    cfAccessClientSecret,
    allowInitialUnconfiguredDeploy,
    fetchImpl,
    timeoutMs,
    logger,
  });

  const log = logger?.log ?? console.log;
  log(
    `[deploy-verify] OK — origin=${smoke.origin}, /api/bootstrap=${smoke.bootstrapStatus} (${smoke.bootstrapMode}), ` +
      `/sub probe=${smoke.subStatus}, /mcp=${smoke.mcpStatus} (${smoke.mcpError}), ` +
      `versionsApi=${versionsApi.skipped ? "skipped" : "verified"}.`
  );

  return {
    ok: true,
    workerName: scriptName,
    origin: targetOrigin,
    secrets,
    versionsApi,
    smoke,
  };
}

export async function main(argv = process.argv.slice(2), deps = {}) {
  const parsed = parseVerifyArgs(argv);
  if (parsed.help) {
    (deps.logger?.log ?? console.log)(
      "Usage: node scripts/verify-deploy.mjs [--config wrangler.jsonc] [--origin https://tower.example.com] [--skip-remote-secrets] [--timeout-ms 10000]"
    );
    return { ok: true, help: true };
  }

  const env = deps.env ?? process.env;
  return runVerifyDeploy({
    ...parsed,
    allowInitialUnconfiguredDeploy:
      deps.allowInitialUnconfiguredDeploy ?? isInitialUnconfiguredDeploy(env),
    cloudflareApiToken: deps.cloudflareApiToken ?? env.CLOUDFLARE_API_TOKEN ?? "",
    cloudflareAccountId: deps.cloudflareAccountId ?? env.CLOUDFLARE_ACCOUNT_ID ?? "",
    cfAccessClientId: deps.cfAccessClientId ?? env.CF_ACCESS_CLIENT_ID ?? "",
    cfAccessClientSecret: deps.cfAccessClientSecret ?? env.CF_ACCESS_CLIENT_SECRET ?? "",
    cwd: deps.cwd ?? process.cwd(),
    execRunner: deps.execRunner ?? defaultExecRunner,
    fetchImpl: deps.fetchImpl ?? globalThis.fetch,
    logger: deps.logger ?? console,
  });
}

function isDirectExecution() {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  try {
    await main();
  } catch (err) {
    console.error(`[deploy-verify] FAILED: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
