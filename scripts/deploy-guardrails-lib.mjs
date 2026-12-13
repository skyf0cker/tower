import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export const PLACEHOLDER_DATABASE_ID = "00000000-0000-0000-0000-000000000000";
export const REQUIRED_CF_ACCESS_SECRETS = ["CF_ACCESS_TEAM_DOMAIN", "CF_ACCESS_AUD"];

/**
 * Strip `//` line comments, `/* ... *\/` block comments, and trailing commas
 * outside JSON strings, then parse as JSON.
 */
export function parseJsonc(text, sourceLabel = "JSONC") {
  if (typeof text !== "string") {
    throw new TypeError(`${sourceLabel}: expected string input`);
  }

  let withoutComments = "";
  let inString = false;
  let escaped = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];

    if (inLineComment) {
      if (ch === "\n" || ch === "\r") {
        inLineComment = false;
        withoutComments += ch;
      }
      continue;
    }

    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i += 1;
        withoutComments += " ";
      } else if (ch === "\n" || ch === "\r") {
        withoutComments += ch;
      }
      continue;
    }

    if (inString) {
      withoutComments += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      withoutComments += ch;
    } else if (ch === "/" && next === "/") {
      inLineComment = true;
      i += 1;
    } else if (ch === "/" && next === "*") {
      inBlockComment = true;
      i += 1;
    } else {
      withoutComments += ch;
    }
  }

  if (inBlockComment) {
    throw new SyntaxError(`${sourceLabel}: unterminated block comment`);
  }

  let cleaned = "";
  inString = false;
  escaped = false;

  for (let i = 0; i < withoutComments.length; i++) {
    const ch = withoutComments[i];

    if (inString) {
      cleaned += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      cleaned += ch;
      continue;
    }

    if (ch === ",") {
      let j = i + 1;
      while (j < withoutComments.length && /\s/.test(withoutComments[j])) {
        j += 1;
      }
      if (withoutComments[j] === "}" || withoutComments[j] === "]") {
        // Omit trailing comma before closing bracket/brace
        continue;
      }
    }

    cleaned += ch;
  }

  try {
    return JSON.parse(cleaned);
  } catch (err) {
    throw new SyntaxError(
      `${sourceLabel}: failed to parse JSONC (${err instanceof Error ? err.message : String(err)})`
    );
  }
}

/**
 * Read and parse a JSON or JSONC file from disk.
 */
export function readJsoncFile(filePath) {
  if (!fs.existsSync(filePath)) {
    throw new Error(`Config file not found: ${filePath}`);
  }
  const raw = fs.readFileSync(filePath, "utf8");
  return parseJsonc(raw, filePath);
}

/**
 * Assert that a Wrangler config defines a valid non-placeholder `DB` D1 binding.
 */
export function assertValidD1Binding(config, label = "wrangler config") {
  if (!config || typeof config !== "object" || Array.isArray(config)) {
    throw new Error(`${label}: expected a JSON object`);
  }
  const d1List = config.d1_databases;
  if (!Array.isArray(d1List) || d1List.length === 0) {
    throw new Error(`${label}: missing non-empty "d1_databases" array`);
  }
  const dbEntry = d1List.find((entry) => entry && typeof entry === "object" && entry.binding === "DB");
  if (!dbEntry) {
    throw new Error(`${label}: "d1_databases" must include a binding named "DB"`);
  }
  const dbId = typeof dbEntry.database_id === "string" ? dbEntry.database_id.trim() : "";
  if (!dbId) {
    throw new Error(`${label}: D1 binding "DB" is missing a non-empty "database_id"`);
  }
  if (dbId.toLowerCase() === PLACEHOLDER_DATABASE_ID || /^0+(-0+)*$/.test(dbId)) {
    throw new Error(
      `${label}: D1 binding "DB" still uses placeholder database_id "${dbId}"; replace it with your real D1 UUID`
    );
  }
  return dbEntry;
}

/**
 * Validate source `wrangler.jsonc` required fields (`name`, `main`, `DB`, and `routes`).
 */
export function validateSourceWranglerConfig(config, options = {}) {
  const { allowNoRoutes = false, label = "wrangler.jsonc" } = options;
  if (!config || typeof config !== "object" || Array.isArray(config)) {
    throw new Error(`${label}: expected a JSON object`);
  }
  if (typeof config.name !== "string" || config.name.trim().length === 0) {
    throw new Error(`${label}: missing non-empty string "name"`);
  }
  if (typeof config.main !== "string" || config.main.trim().length === 0) {
    throw new Error(`${label}: missing non-empty string "main"`);
  }

  assertValidD1Binding(config, label);

  if (!allowNoRoutes) {
    const routes = config.routes;
    const hasPattern =
      Array.isArray(routes) &&
      routes.some((r) => r && typeof r === "object" && typeof r.pattern === "string" && r.pattern.trim().length > 0);
    if (!hasPattern) {
      throw new Error(
        `${label}: "routes" must be non-empty with at least one route "pattern" (or pass --allow-no-routes)`
      );
    }
  }

  return config;
}

/**
 * Derive an HTTPS origin from `--origin` or `wrangler.jsonc` `routes[0].pattern`.
 */
export function resolveTargetOrigin(config, explicitOrigin) {
  if (explicitOrigin !== undefined && explicitOrigin !== null) {
    const trimmed = String(explicitOrigin).trim();
    if (!trimmed) {
      throw new Error("--origin must be a non-empty URL (e.g. https://tower.example.com)");
    }
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error(`--origin must use http:// or https:// (got ${parsed.protocol})`);
    }
    return parsed.origin;
  }

  const routes = Array.isArray(config?.routes) ? config.routes : [];
  const firstRoute = routes.find(
    (r) => r && typeof r === "object" && typeof r.pattern === "string" && r.pattern.trim().length > 0
  );
  if (!firstRoute) {
    throw new Error(
      "Cannot derive target origin: wrangler.jsonc has no routes[0].pattern (pass --origin https://...)"
    );
  }

  const rawPattern = firstRoute.pattern.trim();
  if (/^https?:\/\//i.test(rawPattern)) {
    const normalized = rawPattern.replace(/\/\*+$/, "/");
    const parsed = new URL(normalized);
    if (parsed.hostname.includes("*")) {
      throw new Error(
        `Cannot derive origin from wildcard route "${rawPattern}"; pass --origin https://... explicitly`
      );
    }
    return parsed.origin;
  }

  const hostPart = rawPattern.split("/")[0].trim();
  if (!hostPart || hostPart.includes("*")) {
    throw new Error(
      `Cannot derive origin from route pattern "${rawPattern}"; pass --origin https://... explicitly`
    );
  }
  return new URL(`https://${hostPart}`).origin;
}

/**
 * Default process runner using `spawnSync` without a shell.
 */
export function defaultExecRunner(command, args, options = {}) {
  const result = spawnSync(command, args, {
    encoding: "utf8",
    cwd: options.cwd,
    env: options.env,
  });
  return {
    status: result.status ?? (result.error ? 1 : 0),
    stdout: result.stdout || "",
    stderr: result.stderr || "",
    error: result.error,
  };
}

export function isInitialUnconfiguredDeploy(env = process.env) {
  return env?.ALLOW_INITIAL_UNCONFIGURED_DEPLOY === "1";
}

export function emitInitialBootstrapWarning(logger, contextLabel) {
  const warn = logger?.warn ?? console.warn;
  warn(
    `[WARN] ${contextLabel}: ALLOW_INITIAL_UNCONFIGURED_DEPLOY=1 allowed missing CF Access secrets (${REQUIRED_CF_ACCESS_SECRETS.join(", ")}). ` +
      `Run immediately after initial deploy:\n` +
      `  npx wrangler secret put CF_ACCESS_TEAM_DOMAIN\n` +
      `  npx wrangler secret put CF_ACCESS_AUD\n` +
      `  npm run deploy:verify`
  );
}

/**
 * Check remote Worker secrets by name via `npx wrangler secret list --format json`.
 * Never logs or returns secret values.
 */
export function checkRemoteSecrets({
  configPath = "wrangler.jsonc",
  cwd = process.cwd(),
  allowInitialUnconfiguredDeploy = false,
  skipRemoteSecrets = false,
  execRunner = defaultExecRunner,
  logger = console,
} = {}) {
  if (skipRemoteSecrets) {
    (logger?.warn ?? console.warn)("[WARN] Skipping remote secret validation (--skip-remote-secrets).");
    return { ok: true, skipped: true, present: [], missing: [] };
  }

  const args = ["wrangler", "secret", "list", "--format", "json"];
  if (configPath) {
    args.push("--config", configPath);
  }

  const res = execRunner("npx", args, { cwd });
  if (res.error) {
    throw new Error(`Failed to execute "npx wrangler secret list": ${res.error.message}`);
  }

  if (res.status !== 0) {
    const combined = `${res.stderr || ""}\n${res.stdout || ""}`.trim();
    const isWorkerMissing =
      /not found/i.test(combined) ||
      /does not exist/i.test(combined) ||
      /wrangler deploy.*first/i.test(combined);

    if (allowInitialUnconfiguredDeploy && isWorkerMissing) {
      emitInitialBootstrapWarning(logger, "Remote secret check");
      return {
        ok: true,
        initialBootstrapBypass: true,
        present: [],
        missing: [...REQUIRED_CF_ACCESS_SECRETS],
      };
    }

    throw new Error(
      `npx wrangler secret list --format json exited with status ${res.status}${combined ? `: ${combined}` : ""}`
    );
  }

  let parsed;
  try {
    parsed = JSON.parse(res.stdout || "");
  } catch (err) {
    throw new Error(
      `Failed to parse JSON from "npx wrangler secret list --format json": ${err instanceof Error ? err.message : String(err)}`
    );
  }

  if (!Array.isArray(parsed)) {
    throw new Error('Unexpected output from "npx wrangler secret list --format json": expected a JSON array');
  }

  const presentNames = new Set(
    parsed
      .map((entry) => (entry && typeof entry === "object" && typeof entry.name === "string" ? entry.name.trim() : ""))
      .filter(Boolean)
  );

  const missing = REQUIRED_CF_ACCESS_SECRETS.filter((name) => !presentNames.has(name));
  if (missing.length > 0) {
    if (allowInitialUnconfiguredDeploy) {
      emitInitialBootstrapWarning(logger, "Remote secret check");
      return {
        ok: true,
        initialBootstrapBypass: true,
        present: [...presentNames],
        missing,
      };
    }
    throw new Error(
      `Missing required Cloudflare Worker secret(s): ${missing.join(", ")}. ` +
        `Set them with \`npx wrangler secret put <NAME>\` before deploying ` +
        `(or set ALLOW_INITIAL_UNCONFIGURED_DEPLOY=1 for first-time bootstrap only).`
    );
  }

  return {
    ok: true,
    present: [...presentNames],
    missing: [],
  };
}

/**
 * Resolve a config path relative to `cwd` if not already absolute.
 */
export function resolveFromCwd(cwd, targetPath) {
  return path.isAbsolute(targetPath) ? targetPath : path.resolve(cwd, targetPath);
}
