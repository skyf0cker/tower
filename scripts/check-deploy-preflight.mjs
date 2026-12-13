import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  assertValidD1Binding,
  checkRemoteSecrets,
  defaultExecRunner,
  isInitialUnconfiguredDeploy,
  parseJsonc,
  readJsoncFile,
  resolveFromCwd,
  validateSourceWranglerConfig,
} from "./deploy-guardrails-lib.mjs";

export { parseJsonc, validateSourceWranglerConfig };

/**
 * Parse CLI arguments for `check-deploy-preflight.mjs`.
 */
export function parsePreflightArgs(argv) {
  const args = {
    phase: "prebuild",
    configPath: "wrangler.jsonc",
    allowNoRoutes: false,
    skipRemoteSecrets: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === "--help" || token === "-h") {
      args.help = true;
    } else if (token === "--allow-no-routes") {
      args.allowNoRoutes = true;
    } else if (token === "--skip-remote-secrets") {
      args.skipRemoteSecrets = true;
    } else if (token === "--phase") {
      const value = argv[++i];
      if (!value || value.startsWith("-")) {
        throw new Error("--phase requires a value: prebuild or predeploy");
      }
      args.phase = value;
    } else if (token.startsWith("--phase=")) {
      args.phase = token.slice("--phase=".length);
    } else if (token === "--config") {
      const value = argv[++i];
      if (!value || value.startsWith("-")) {
        throw new Error("--config requires a file path");
      }
      args.configPath = value;
    } else if (token.startsWith("--config=")) {
      args.configPath = token.slice("--config=".length);
    } else {
      throw new Error(`Unknown argument: ${token}`);
    }
  }

  if (args.phase !== "prebuild" && args.phase !== "predeploy") {
    throw new Error(`Invalid --phase "${args.phase}": expected "prebuild" or "predeploy"`);
  }

  return args;
}

/**
 * Validate the emitted build Wrangler config (`main` and `DB` D1 binding).
 */
export function validateEmittedWorkerConfig(emittedConfig, label = "emitted deploy config") {
  if (!emittedConfig || typeof emittedConfig !== "object" || Array.isArray(emittedConfig)) {
    throw new Error(`${label}: expected a JSON object`);
  }
  if (typeof emittedConfig.main !== "string" || emittedConfig.main.trim().length === 0) {
    throw new Error(
      `${label}: missing "main" entrypoint (possible assets-only build that would wipe Worker bindings!)`
    );
  }
  assertValidD1Binding(emittedConfig, label);
  return emittedConfig;
}

/**
 * Locate the generated deploy config via `.wrangler/deploy/config.json` (following `configPath`)
 * or fallback `dist/<name>/wrangler.json`, and validate its emitted bindings.
 */
export function validateEmittedBuildArtifacts({ cwd = process.cwd(), workerName } = {}) {
  const deployPointerPath = path.resolve(cwd, ".wrangler", "deploy", "config.json");
  let emittedConfigPath = null;

  if (fs.existsSync(deployPointerPath)) {
    const pointer = readJsoncFile(deployPointerPath);
    if (!pointer || typeof pointer !== "object" || typeof pointer.configPath !== "string" || !pointer.configPath.trim()) {
      throw new Error(
        `${deployPointerPath}: missing required string "configPath" pointing to built Worker config`
      );
    }
    emittedConfigPath = path.resolve(path.dirname(deployPointerPath), pointer.configPath);
    if (!fs.existsSync(emittedConfigPath)) {
      throw new Error(
        `Emitted deploy config referenced by ${deployPointerPath} does not exist: ${emittedConfigPath}`
      );
    }
  } else {
    const candidates = [];
    if (workerName) {
      candidates.push(path.resolve(cwd, "dist", workerName, "wrangler.json"));
    }
    const distDir = path.resolve(cwd, "dist");
    if (fs.existsSync(distDir) && fs.statSync(distDir).isDirectory()) {
      for (const entry of fs.readdirSync(distDir, { withFileTypes: true })) {
        if (entry.isDirectory()) {
          const candidate = path.resolve(distDir, entry.name, "wrangler.json");
          if (!candidates.includes(candidate)) {
            candidates.push(candidate);
          }
        }
      }
    }
    emittedConfigPath = candidates.find((candidate) => fs.existsSync(candidate)) || null;
  }

  if (!emittedConfigPath) {
    throw new Error(
      `No generated deploy config found at ${deployPointerPath} or dist/<worker>/wrangler.json. ` +
        `Run "npm run build" first and verify @cloudflare/vite-plugin emitted a Worker config (not an assets-only build).`
    );
  }

  const emittedConfig = readJsoncFile(emittedConfigPath);
  validateEmittedWorkerConfig(emittedConfig, emittedConfigPath);
  return { emittedConfigPath, emittedConfig };
}

/**
 * Execute prebuild or predeploy guardrails.
 */
export function runDeployPreflight(options = {}) {
  const {
    phase = "prebuild",
    configPath = "wrangler.jsonc",
    allowNoRoutes = false,
    skipRemoteSecrets = false,
    allowInitialUnconfiguredDeploy = isInitialUnconfiguredDeploy(process.env),
    cwd = process.cwd(),
    execRunner = defaultExecRunner,
    logger = console,
  } = options;

  if (phase !== "prebuild" && phase !== "predeploy") {
    throw new Error(`Invalid phase "${phase}": expected "prebuild" or "predeploy"`);
  }

  const resolvedConfigPath = resolveFromCwd(cwd, configPath);
  const sourceConfig = readJsoncFile(resolvedConfigPath);
  validateSourceWranglerConfig(sourceConfig, {
    allowNoRoutes,
    label: configPath,
  });

  let emittedConfigPath = null;
  if (phase === "predeploy") {
    const artifact = validateEmittedBuildArtifacts({
      cwd,
      workerName: sourceConfig.name,
    });
    emittedConfigPath = artifact.emittedConfigPath;
  }

  const secrets = checkRemoteSecrets({
    configPath,
    cwd,
    allowInitialUnconfiguredDeploy,
    skipRemoteSecrets,
    execRunner,
    logger,
  });

  const log = logger?.log ?? console.log;
  const secretState = secrets.skipped
    ? "skipped"
    : secrets.initialBootstrapBypass
      ? "initial-bootstrap-bypass"
      : `verified (${secrets.present.length} present)`;
  log(
    `[deploy-preflight:${phase}] OK — worker="${sourceConfig.name}", DB binding verified` +
      (emittedConfigPath ? `, artifact="${path.relative(cwd, emittedConfigPath) || emittedConfigPath}"` : "") +
      `, remote secrets=${secretState}.`
  );

  return {
    ok: true,
    phase,
    workerName: sourceConfig.name,
    configPath: resolvedConfigPath,
    emittedConfigPath,
    secrets,
  };
}

export function main(argv = process.argv.slice(2), deps = {}) {
  const parsed = parsePreflightArgs(argv);
  if (parsed.help) {
    (deps.logger?.log ?? console.log)(
      "Usage: node scripts/check-deploy-preflight.mjs [--phase prebuild|predeploy] [--config wrangler.jsonc] [--allow-no-routes] [--skip-remote-secrets]"
    );
    return { ok: true, help: true };
  }
  return runDeployPreflight({
    ...parsed,
    allowInitialUnconfiguredDeploy:
      deps.allowInitialUnconfiguredDeploy ?? isInitialUnconfiguredDeploy(deps.env ?? process.env),
    cwd: deps.cwd ?? process.cwd(),
    execRunner: deps.execRunner ?? defaultExecRunner,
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
    main();
  } catch (err) {
    console.error(`[deploy-preflight] FAILED: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
