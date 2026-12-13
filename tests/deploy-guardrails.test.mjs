import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import {
  parseJsonc,
  parsePreflightArgs,
  runDeployPreflight,
} from "../scripts/check-deploy-preflight.mjs";
import {
  parseVerifyArgs,
  probePublicEndpoints,
  runVerifyDeploy,
  verifyVersionsApiBindings,
} from "../scripts/verify-deploy.mjs";

const tempDirs = [];

function makeTempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tower-guardrails-"));
  tempDirs.push(dir);
  return dir;
}

function makeSilentLogger() {
  const logs = [];
  const warns = [];
  return {
    logs,
    warns,
    log: (...args) => logs.push(args.join(" ")),
    warn: (...args) => warns.push(args.join(" ")),
    error: (...args) => warns.push(args.join(" ")),
  };
}

function makeHealthySecretsRunner(secrets = [{ name: "CF_ACCESS_TEAM_DOMAIN" }, { name: "CF_ACCESS_AUD" }]) {
  return (_cmd, _args) => ({
    status: 0,
    stdout: JSON.stringify(secrets),
    stderr: "",
  });
}

function writeValidWranglerConfig(dir, overrides = {}) {
  const config = {
    name: "tower",
    main: "./src/worker/index.ts",
    keep_vars: true,
    routes: [{ pattern: "tower.example.com", custom_domain: true }],
    d1_databases: [
      {
        binding: "DB",
        database_name: "tower-db",
        database_id: "11111111-2222-3333-4444-555555555555",
      },
    ],
    ...overrides,
  };
  fs.writeFileSync(path.join(dir, "wrangler.jsonc"), JSON.stringify(config, null, 2));
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("JSONC parser", () => {
  it("strips // line comments, /* */ block comments, and trailing commas while preserving URLs and string escapes", () => {
    const raw = `{
      // Leading line comment
      "url": "https://tower.example.com/api/*keep*/?a=1//keep",
      "escaped": "quote \\" // still inside string /* not comment */",
      /* Multi-line
         block comment */
      "routes": [
        {
          "pattern": "tower.example.com",
          "custom_domain": true,
        },
      ],
    }`;
    const parsed = parseJsonc(raw, "test.jsonc");
    assert.equal(parsed.url, "https://tower.example.com/api/*keep*/?a=1//keep");
    assert.equal(parsed.escaped, 'quote " // still inside string /* not comment */');
    assert.deepEqual(parsed.routes, [{ pattern: "tower.example.com", custom_domain: true }]);
  });

  it("rejects unterminated block comments and invalid JSON syntax", () => {
    assert.throws(() => parseJsonc('{ "a": 1 /* unterminated }'), /unterminated block comment/i);
    assert.throws(() => parseJsonc('{ "a": [1,,2] }'), /failed to parse JSONC/i);
  });

  it("parses repository wrangler.example.jsonc cleanly and enforces keep_vars=true", () => {
    const raw = fs.readFileSync(path.resolve(process.cwd(), "wrangler.example.jsonc"), "utf8");
    const example = parseJsonc(raw, "wrangler.example.jsonc");
    assert.equal(example.name, "tower");
    assert.equal(example.keep_vars, true);
    assert.equal(example.d1_databases[0].binding, "DB");
  });
});

describe("check-deploy-preflight", () => {
  it("passes prebuild with valid wrangler.jsonc and required remote secrets", () => {
    const dir = makeTempDir();
    writeValidWranglerConfig(dir);
    const logger = makeSilentLogger();

    const res = runDeployPreflight({
      phase: "prebuild",
      cwd: dir,
      execRunner: makeHealthySecretsRunner(),
      logger,
    });

    assert.equal(res.ok, true);
    assert.equal(res.workerName, "tower");
    assert.equal(res.secrets.present.length, 2);
  });

  it("rejects missing wrangler.jsonc", () => {
    const dir = makeTempDir();
    assert.throws(
      () =>
        runDeployPreflight({
          phase: "prebuild",
          cwd: dir,
          execRunner: makeHealthySecretsRunner(),
          logger: makeSilentLogger(),
        }),
      /Config file not found/
    );
  });

  it("rejects placeholder database_id (00000000-0000-0000-0000-000000000000)", () => {
    const dir = makeTempDir();
    writeValidWranglerConfig(dir, {
      d1_databases: [
        {
          binding: "DB",
          database_name: "tower-db",
          database_id: "00000000-0000-0000-0000-000000000000",
        },
      ],
    });

    assert.throws(
      () =>
        runDeployPreflight({
          phase: "prebuild",
          cwd: dir,
          execRunner: makeHealthySecretsRunner(),
          logger: makeSilentLogger(),
        }),
      /placeholder database_id/i
    );
  });

  it("rejects missing DB binding", () => {
    const dir = makeTempDir();
    writeValidWranglerConfig(dir, {
      d1_databases: [
        {
          binding: "OTHER_DB",
          database_name: "other-db",
          database_id: "11111111-2222-3333-4444-555555555555",
        },
      ],
    });

    assert.throws(
      () =>
        runDeployPreflight({
          phase: "prebuild",
          cwd: dir,
          execRunner: makeHealthySecretsRunner(),
          logger: makeSilentLogger(),
        }),
      /binding named "DB"/
    );
  });

  it("rejects missing main", () => {
    const dir = makeTempDir();
    writeValidWranglerConfig(dir, { main: "  " });

    assert.throws(
      () =>
        runDeployPreflight({
          phase: "prebuild",
          cwd: dir,
          execRunner: makeHealthySecretsRunner(),
          logger: makeSilentLogger(),
        }),
      /missing non-empty string "main"/
    );
  });

  it("rejects missing routes unless --allow-no-routes is enabled", () => {
    const dir = makeTempDir();
    writeValidWranglerConfig(dir, { routes: [] });

    assert.throws(
      () =>
        runDeployPreflight({
          phase: "prebuild",
          cwd: dir,
          execRunner: makeHealthySecretsRunner(),
          logger: makeSilentLogger(),
        }),
      /"routes" must be non-empty/
    );

    const parsedFlags = parsePreflightArgs(["--allow-no-routes"]);
    assert.equal(parsedFlags.allowNoRoutes, true);
    const allowed = runDeployPreflight({
      ...parsedFlags,
      cwd: dir,
      execRunner: makeHealthySecretsRunner(),
      logger: makeSilentLogger(),
    });
    assert.equal(allowed.ok, true);
  });

  it("validates generated .wrangler/deploy/config.json artifact in predeploy phase and rejects assets-only builds", () => {
    const dir = makeTempDir();
    writeValidWranglerConfig(dir);

    // Missing build artifacts -> reject
    assert.throws(
      () =>
        runDeployPreflight({
          phase: "predeploy",
          cwd: dir,
          execRunner: makeHealthySecretsRunner(),
          logger: makeSilentLogger(),
        }),
      /No generated deploy config found/
    );

    // Assets-only emitted config (no main / empty d1_databases) -> reject
    fs.mkdirSync(path.join(dir, ".wrangler", "deploy"), { recursive: true });
    fs.mkdirSync(path.join(dir, "dist", "tower"), { recursive: true });
    fs.writeFileSync(
      path.join(dir, ".wrangler", "deploy", "config.json"),
      JSON.stringify({ configPath: "../../dist/tower/wrangler.json" })
    );
    fs.writeFileSync(
      path.join(dir, "dist", "tower", "wrangler.json"),
      JSON.stringify({ name: "tower", assets: { directory: "../client" } })
    );

    assert.throws(
      () =>
        runDeployPreflight({
          phase: "predeploy",
          cwd: dir,
          execRunner: makeHealthySecretsRunner(),
          logger: makeSilentLogger(),
        }),
      /assets-only build/i
    );

    // Emitted config with main + DB -> pass
    fs.writeFileSync(
      path.join(dir, "dist", "tower", "wrangler.json"),
      JSON.stringify({
        name: "tower",
        main: "index.js",
        d1_databases: [{ binding: "DB", database_id: "11111111-2222-3333-4444-555555555555" }],
      })
    );

    const okRes = runDeployPreflight({
      phase: "predeploy",
      cwd: dir,
      execRunner: makeHealthySecretsRunner(),
      logger: makeSilentLogger(),
    });
    assert.equal(okRes.ok, true);
    assert.match(okRes.emittedConfigPath, /dist\/tower\/wrangler\.json$/);
  });

  it("rejects missing remote secrets and never logs secret values", () => {
    const dir = makeTempDir();
    writeValidWranglerConfig(dir);
    const logger = makeSilentLogger();

    assert.throws(
      () =>
        runDeployPreflight({
          phase: "prebuild",
          cwd: dir,
          execRunner: makeHealthySecretsRunner([{ name: "CF_ACCESS_TEAM_DOMAIN", value: "SUPER_SECRET_DO_NOT_LOG" }]),
          logger,
        }),
      /CF_ACCESS_AUD/
    );

    const allOutput = [...logger.logs, ...logger.warns].join("\n");
    assert.equal(allOutput.includes("SUPER_SECRET_DO_NOT_LOG"), false);
  });

  it("allows initial bootstrap with ALLOW_INITIAL_UNCONFIGURED_DEPLOY=1 and emits prominent warning", () => {
    const dir = makeTempDir();
    writeValidWranglerConfig(dir);

    // Case A: empty secret list
    const loggerA = makeSilentLogger();
    const resA = runDeployPreflight({
      phase: "prebuild",
      cwd: dir,
      allowInitialUnconfiguredDeploy: true,
      execRunner: makeHealthySecretsRunner([]),
      logger: loggerA,
    });
    assert.equal(resA.ok, true);
    assert.equal(resA.secrets.initialBootstrapBypass, true);
    assert.match(loggerA.warns.join("\n"), /wrangler secret put CF_ACCESS_TEAM_DOMAIN/);
    assert.match(loggerA.warns.join("\n"), /wrangler secret put CF_ACCESS_AUD/);

    // Case B: Worker does not exist yet on Cloudflare
    const loggerB = makeSilentLogger();
    const resB = runDeployPreflight({
      phase: "prebuild",
      cwd: dir,
      allowInitialUnconfiguredDeploy: true,
      execRunner: () => ({
        status: 1,
        stdout: "",
        stderr: 'Worker "tower" not found. Run `wrangler deploy` first to create it.',
      }),
      logger: loggerB,
    });
    assert.equal(resB.ok, true);
    assert.equal(resB.secrets.initialBootstrapBypass, true);
    assert.match(loggerB.warns.join("\n"), /ALLOW_INITIAL_UNCONFIGURED_DEPLOY=1/);
  });
});

describe("verify-deploy", () => {
  function makeMockFetch(routes) {
    const calls = [];
    const fetchImpl = async (url, init = {}) => {
      calls.push({ url: String(url), init });
      const parsed = new URL(String(url));
      const key = `${init.method || "GET"} ${parsed.pathname}`;
      const handler = routes[key] || routes[parsed.origin + parsed.pathname] || routes[String(url)];
      if (!handler) {
        throw new Error(`Unexpected fetch call: ${key} (${url})`);
      }
      return typeof handler === "function" ? handler(url, init) : handler;
    };
    fetchImpl.calls = calls;
    return fetchImpl;
  }

  it("passes on 302 Access redirect, 401 MISSING_CF_ACCESS_JWT, and 200 Service Token + 404 /sub + 401 /mcp + Versions API", async () => {
    const dir = makeTempDir();
    writeValidWranglerConfig(dir);

    for (const bootstrapHandler of [
      () =>
        new Response(null, {
          status: 302,
          headers: { location: "https://myteam.cloudflareaccess.com/cdn-cgi/access/login/tower" },
        }),
      () =>
        new Response(JSON.stringify({ error: "MISSING_CF_ACCESS_JWT" }), {
          status: 401,
          headers: { "content-type": "application/json" },
        }),
      (_url, init) => {
        assert.equal(init.headers["CF-Access-Client-Id"], "cid-123");
        assert.equal(init.headers["CF-Access-Client-Secret"], "csec-456");
        return new Response(JSON.stringify({ auth: { mode: "cf_access" } }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    ]) {
      const fetchImpl = makeMockFetch({
        "GET /client/v4/accounts/acc-123/workers/scripts/tower/versions": () =>
          new Response(
            JSON.stringify({
              success: true,
              result: {
                items: [
                  {
                    id: "v15",
                    resources: {
                      bindings: [
                        { name: "DB", type: "d1" },
                        { name: "CF_ACCESS_TEAM_DOMAIN", type: "secret_text" },
                        { name: "CF_ACCESS_AUD", type: "secret_text" },
                      ],
                    },
                  },
                ],
              },
            }),
            { status: 200, headers: { "content-type": "application/json" } }
          ),
        "GET /api/bootstrap": bootstrapHandler,
        "GET /sub/__tower_deploy_probe__": () => new Response("404 Not Found\n", { status: 404 }),
        "POST /mcp": () =>
          new Response(JSON.stringify({ error: "MISSING_MCP_AUTH" }), {
            status: 401,
            headers: { "content-type": "application/json" },
          }),
      });

      const res = await runVerifyDeploy({
        cwd: dir,
        cloudflareAccountId: "acc-123",
        cloudflareApiToken: "tok-xyz",
        cfAccessClientId: "cid-123",
        cfAccessClientSecret: "csec-456",
        execRunner: makeHealthySecretsRunner(),
        fetchImpl,
        logger: makeSilentLogger(),
      });

      assert.equal(res.ok, true);
      assert.equal(res.origin, "https://tower.example.com");
      assert.equal(res.versionsApi.hasD1Db, true);
      assert.equal(res.smoke.subStatus, 404);
      assert.equal(res.smoke.mcpStatus, 401);
    }
  });

  it("fails immediately when /api/bootstrap returns 403 UNCONFIGURED_CF_ACCESS or 200 HTML fallback", async () => {
    const fetch403 = makeMockFetch({
      "GET /api/bootstrap": () =>
        new Response(JSON.stringify({ error: "UNCONFIGURED_CF_ACCESS" }), {
          status: 403,
          headers: { "content-type": "application/json" },
        }),
    });

    await assert.rejects(
      () =>
        probePublicEndpoints({
          origin: "https://tower.example.com",
          fetchImpl: fetch403,
          logger: makeSilentLogger(),
        }),
      /UNCONFIGURED_CF_ACCESS/
    );

    const fetchHtml = makeMockFetch({
      "GET /api/bootstrap": () =>
        new Response("<!doctype html><html></html>", {
          status: 200,
          headers: { "content-type": "text/html; charset=utf-8" },
        }),
    });

    await assert.rejects(
      () =>
        probePublicEndpoints({
          origin: "https://tower.example.com",
          fetchImpl: fetchHtml,
          logger: makeSilentLogger(),
        }),
      /text\/html/
    );
  });

  it("fails when /sub returns 302 or /mcp returns 302 or 403", async () => {
    const fetchSub302 = makeMockFetch({
      "GET /api/bootstrap": () =>
        new Response(null, {
          status: 302,
          headers: { location: "https://myteam.cloudflareaccess.com/cdn-cgi/access/login" },
        }),
      "GET /sub/__tower_deploy_probe__": () =>
        new Response(null, {
          status: 302,
          headers: { location: "https://myteam.cloudflareaccess.com/cdn-cgi/access/login" },
        }),
    });

    await assert.rejects(
      () =>
        probePublicEndpoints({
          origin: "https://tower.example.com",
          fetchImpl: fetchSub302,
          logger: makeSilentLogger(),
        }),
      /\/sub\/__tower_deploy_probe__ returned 302/
    );

    for (const badMcpResp of [
      () =>
        new Response(null, {
          status: 302,
          headers: { location: "https://myteam.cloudflareaccess.com/cdn-cgi/access/login" },
        }),
      () =>
        new Response(JSON.stringify({ error: "UNCONFIGURED_MCP_AUTH" }), {
          status: 403,
          headers: { "content-type": "application/json" },
        }),
    ]) {
      const fetchBadMcp = makeMockFetch({
        "GET /api/bootstrap": () =>
          new Response(JSON.stringify({ error: "MISSING_CF_ACCESS_JWT" }), {
            status: 401,
            headers: { "content-type": "application/json" },
          }),
        "GET /sub/__tower_deploy_probe__": () => new Response("404 Not Found\n", { status: 404 }),
        "POST /mcp": badMcpResp,
      });

      await assert.rejects(
        () =>
          probePublicEndpoints({
            origin: "https://tower.example.com",
            fetchImpl: fetchBadMcp,
            logger: makeSilentLogger(),
          }),
        /POST \/mcp returned (302|403)/
      );
    }
  });

  it("fails when remote secret is missing or Versions API reports missing DB or secret_text binding", async () => {
    const dir = makeTempDir();
    writeValidWranglerConfig(dir);

    await assert.rejects(
      () =>
        runVerifyDeploy({
          cwd: dir,
          execRunner: makeHealthySecretsRunner([{ name: "CF_ACCESS_TEAM_DOMAIN" }]),
          fetchImpl: makeMockFetch({}),
          logger: makeSilentLogger(),
        }),
      /CF_ACCESS_AUD/
    );

    const fetchMissingDb = makeMockFetch({
      "GET /client/v4/accounts/acc-123/workers/scripts/tower/versions": () =>
        new Response(
          JSON.stringify({
            success: true,
            result: {
              items: [
                {
                  id: "v14",
                  resources: {
                    bindings: [],
                  },
                },
              ],
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        ),
    });

    await assert.rejects(
      () =>
        verifyVersionsApiBindings({
          accountId: "acc-123",
          apiToken: "tok-xyz",
          scriptName: "tower",
          fetchImpl: fetchMissingDb,
          logger: makeSilentLogger(),
        }),
      /missing D1 binding "DB"/
    );

    const fetchMissingSecretBinding = makeMockFetch({
      "GET /client/v4/accounts/acc-123/workers/scripts/tower/versions": () =>
        new Response(
          JSON.stringify({
            success: true,
            result: {
              items: [
                {
                  id: "v15",
                  resources: {
                    bindings: [
                      { name: "DB", type: "d1" },
                      { name: "CF_ACCESS_TEAM_DOMAIN", type: "secret_text" },
                    ],
                  },
                },
              ],
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        ),
    });

    await assert.rejects(
      () =>
        verifyVersionsApiBindings({
          accountId: "acc-123",
          apiToken: "tok-xyz",
          scriptName: "tower",
          fetchImpl: fetchMissingSecretBinding,
          logger: makeSilentLogger(),
        }),
      /missing secret_text binding\(s\): CF_ACCESS_AUD/
    );
  });

  it("supports --origin override when routes are wildcard or omitted, and accepts 401 MISSING_MCP_TOKEN", async () => {
    const dir = makeTempDir();
    writeValidWranglerConfig(dir, { routes: [{ pattern: "*.example.com/*" }] });

    const parsed = parseVerifyArgs(["--origin", "https://custom.tower.dev/"]);
    assert.equal(parsed.origin, "https://custom.tower.dev/");

    const fetchImpl = makeMockFetch({
      "GET /api/bootstrap": () =>
        new Response(JSON.stringify({ error: "MISSING_CF_ACCESS_JWT" }), {
          status: 401,
          headers: { "content-type": "application/json" },
        }),
      "GET /sub/__tower_deploy_probe__": () => new Response("404 Not Found\n", { status: 404 }),
      "POST /mcp": () =>
        new Response(JSON.stringify({ error: "MISSING_MCP_TOKEN" }), {
          status: 401,
          headers: { "content-type": "application/json" },
        }),
    });

    const res = await runVerifyDeploy({
      cwd: dir,
      origin: parsed.origin,
      execRunner: makeHealthySecretsRunner(),
      fetchImpl,
      logger: makeSilentLogger(),
    });
    assert.equal(res.origin, "https://custom.tower.dev");
    assert.equal(res.smoke.mcpError, "MISSING_MCP_TOKEN");
  });
});
