import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  analyzeManifestAndCors,
  analyzeRuntimeDrift,
  auditSiteSnapshot,
  validateNetworkCallability
} from "../src/driftRules.js";
import { validatePublicHttpsUrl } from "../src/security.js";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const CLEAN_MANIFEST = {
  networks: [{ name: "desk", front_man: "front", hocon: "./desk.network.json" }]
};
const CLEAN_NETWORK = {
  tools: [{ name: "front", instructions: "Help.", tools: [] }]
};
const CLEAN_RUNTIME = {
  "runner.js":
    "function namesWebsiteToolbox() {} function siteActionName() {} function websiteToolRefusal() { return 'Duplicate website tool'; }",
  "engine.js": 'const ok = ["allow", "always", "decline"];',
  "ui.js": 'const eu = "otk_v1_eu_";'
};

test("RDD-01: SSRF guard blocks trailing-dot loopback/metadata, IPv4-compatible IPv6, and NAT64", () => {
  const bypasses = [
    "https://localhost./",
    "https://foo.localhost./",
    "https://x.local./",
    "https://x.internal./",
    "https://metadata./",
    "https://metadata.google.internal./",
    "https://[::127.0.0.1]/",
    "https://[::7f00:1]/",
    "https://[64:ff9b::7f00:1]/",
    "https://[64:ff9b::169.254.169.254]/"
  ];
  for (const url of bypasses) {
    assert.throws(() => validatePublicHttpsUrl(url), `Expected blocked URL: ${url}`);
  }
});

test("RDD-02: browser bridge framing headers hidden by CORS yields DRIFT_RISK, and exposed DENY yields BLOCKED", () => {
  const hiddenReport = auditSiteSnapshot({
    siteUrl: "https://example.pages.dev/",
    manifest: CLEAN_MANIFEST,
    network: CLEAN_NETWORK,
    runtimeFiles: CLEAN_RUNTIME,
    headersByFile: {
      "agent-manifest.json": { "access-control-allow-origin": "*" },
      network: { "access-control-allow-origin": "*" },
      "bridge/action-bridge.html": { "access-control-allow-origin": "*", _framingHeadersHidden: true }
    }
  });
  assert.equal(hiddenReport.verdict, "DRIFT_RISK");
  assert.ok(hiddenReport.issues.some((i) => i.id === "BRIDGE_FRAMING_UNKNOWN"));

  const blockedReport = auditSiteSnapshot({
    siteUrl: "https://example.pages.dev/",
    manifest: CLEAN_MANIFEST,
    network: CLEAN_NETWORK,
    runtimeFiles: CLEAN_RUNTIME,
    headersByFile: {
      "agent-manifest.json": { "access-control-allow-origin": "*" },
      network: { "access-control-allow-origin": "*" },
      "bridge/action-bridge.html": { "x-frame-options": "DENY" }
    }
  });
  assert.equal(blockedReport.verdict, "BLOCKED");
  assert.ok(blockedReport.issues.some((i) => i.id === "BRIDGE_FRAMING_BLOCKED"));
});

test("RDD-03: missing or malformed headersByFile emits CORS_NOT_CHECKED warn -> DRIFT_RISK (never CALLABLE 100)", () => {
  const omitted = auditSiteSnapshot({
    siteUrl: "https://example.pages.dev/",
    manifest: CLEAN_MANIFEST,
    network: CLEAN_NETWORK,
    runtimeFiles: CLEAN_RUNTIME
  });
  assert.equal(omitted.verdict, "DRIFT_RISK");
  assert.ok(omitted.score < 100);
  assert.ok(omitted.issues.some((i) => i.id === "CORS_NOT_CHECKED"));
  assert.ok(omitted.issues.some((i) => i.id === "BRIDGE_FRAMING_NOT_CHECKED"));

  const malformed = auditSiteSnapshot({
    siteUrl: "https://example.pages.dev/",
    manifest: CLEAN_MANIFEST,
    network: CLEAN_NETWORK,
    runtimeFiles: CLEAN_RUNTIME,
    headersByFile: {
      "agent-manifest.json": "not-an-object",
      network: "not-an-object",
      "bridge/action-bridge.html": "not-an-object"
    }
  });
  assert.equal(malformed.verdict, "DRIFT_RISK");
  assert.ok(malformed.issues.some((i) => i.id === "CORS_NOT_CHECKED"));
});

test("RDD-04: non-object entry in manifest.networks[] emits high MANIFEST_NETWORK_ENTRY_INVALID", () => {
  const res = analyzeManifestAndCors(
    { networks: ["not-an-object"] },
    {
      "agent-manifest.json": { "access-control-allow-origin": "*" },
      network: { "access-control-allow-origin": "*" },
      "bridge/action-bridge.html": {}
    }
  );
  assert.equal(res.manifestValid, false);
  assert.ok(res.issues.some((i) => i.id === "MANIFEST_NETWORK_ENTRY_INVALID" && i.severity === "high"));
});

test("RDD-05: non-string entries in agent.tools emit high NETWORK_INVALID_TOOL_REF and fail loadability", () => {
  const res = validateNetworkCallability({
    tools: [
      {
        name: "front",
        instructions: "Help.",
        tools: [{ url: "https://example.com/mcp" }, 7, null]
      }
    ]
  });
  assert.equal(res.loadableByReferenceRuntime, false);
  const invalidRefs = res.issues.filter((i) => i.id === "NETWORK_INVALID_TOOL_REF" && i.severity === "high");
  assert.equal(invalidRefs.length, 3);
});

test("RDD-06: allowLocalhost only permits loopback hosts, still blocking RFC1918 and non-443 remote ports", () => {
  assert.equal(
    validatePublicHttpsUrl("http://127.0.0.1:8787/", { allowLocalhost: true }),
    "http://127.0.0.1:8787/"
  );
  assert.equal(
    validatePublicHttpsUrl("http://localhost:8080/", { allowLocalhost: true }),
    "http://localhost:8080/"
  );
  assert.throws(() => validatePublicHttpsUrl("https://10.0.0.1/", { allowLocalhost: true }));
  assert.throws(() => validatePublicHttpsUrl("https://169.254.169.254/", { allowLocalhost: true }));
  assert.throws(() => validatePublicHttpsUrl("https://example.com:8443/", { allowLocalhost: true }));
});

test("RDD-07 & RDD-08: CLI strips ANSI/control sequences from stdout and hides filesystem paths on missing file", async () => {
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), "oaw-rdd-cli-"));
  try {
    const snapPath = path.join(tmpDir, "ansi.json");
    await writeFile(
      snapPath,
      JSON.stringify({
        siteUrl: "https://example.com/\u001b[2J\u001b[31mRED\u0007",
        manifest: CLEAN_MANIFEST,
        network: CLEAN_NETWORK,
        runtimeFiles: CLEAN_RUNTIME,
        headersByFile: {
          "agent-manifest.json": { "access-control-allow-origin": "*" },
          network: { "access-control-allow-origin": "*" },
          "bridge/action-bridge.html": {}
        }
      })
    );
    const { stdout } = await execFileAsync("node", [path.join(ROOT, "bin/oaw-drift-check.mjs"), "--file", snapPath]);
    assert.ok(!stdout.includes("\u001b"), "ESC control character must be stripped");
    assert.ok(!stdout.includes("\u0007"), "BEL control character must be stripped");

    const missingPath = path.join(tmpDir, "secret-dir-name-missing.json");
    await assert.rejects(
      () => execFileAsync("node", [path.join(ROOT, "bin/oaw-drift-check.mjs"), "--file", missingPath]),
      (err) => {
        const stderr = String(err.stderr || "");
        assert.ok(stderr.includes("Snapshot file not found or not readable"));
        assert.ok(!stderr.includes("secret-dir-name-missing"));
        return true;
      }
    );
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("RDD-09: site/app.js guards PRESETS lookup with Object.hasOwn", async () => {
  const appSrc = await readFile(path.join(ROOT, "site/app.js"), "utf8");
  assert.ok(appSrc.includes("Object.hasOwn(PRESETS, presetId)"));
  assert.ok(appSrc.includes("Object.hasOwn(PRESETS, presetParam)"));
});

test("RDD-10: site/_headers includes HSTS and frame-ancestors 'none' on main pages while keeping /bridge/* frameable", async () => {
  const hdrs = await readFile(path.join(ROOT, "site/_headers"), "utf8");
  assert.ok(hdrs.includes("Strict-Transport-Security: max-age=31536000; includeSubDomains"));
  assert.ok(hdrs.includes("frame-ancestors 'none'"));
  const bridgeSection = hdrs.slice(hdrs.indexOf("/bridge/*"));
  assert.ok(bridgeSection.includes("Access-Control-Allow-Origin: *"));
  assert.ok(!bridgeSection.includes("X-Frame-Options"));
  assert.ok(!bridgeSection.includes("frame-ancestors"));
});

test("RDD-11: dev server blocks symlink escape outside site/ and hides /_headers", async () => {
  const serveSrc = await readFile(path.join(ROOT, "scripts/serve.mjs"), "utf8");
  assert.ok(serveSrc.includes("realpath("));
  assert.ok(serveSrc.includes('pathname === "/_headers"'));
  // Live symlink test against scripts/serve.mjs
  const linkPath = path.join(ROOT, "site", ".tmp_rdd11_symlink_test.json");
  const { spawn } = await import("node:child_process");
  await symlink(path.join(ROOT, "package.json"), linkPath);
  const srv = spawn("node", [path.join(ROOT, "scripts/serve.mjs")], {
    env: { ...process.env, PORT: "8794", HOST: "127.0.0.1" }
  });
  try {
    await new Promise((r) => setTimeout(r, 600));
    const rLink = await fetch("http://127.0.0.1:8794/.tmp_rdd11_symlink_test.json");
    assert.equal(rLink.status, 403);
    const rHdr = await fetch("http://127.0.0.1:8794/_headers");
    assert.equal(rHdr.status, 404);
    const rBridge = await fetch("http://127.0.0.1:8794/bridge/action-bridge.html");
    assert.equal(rBridge.status, 200);
    assert.equal(rBridge.headers.get("x-frame-options"), null);
    assert.ok(!(rBridge.headers.get("content-security-policy") || "").includes("frame-ancestors"));
  } finally {
    srv.kill();
    await rm(linkPath, { force: true });
  }
});

test("RDD-12: stale runner with 892bcb8 markers only inside JS comments is NOT rated current", () => {
  const commentedOnly = `
    // namesWebsiteToolbox siteActionName websiteToolRefusal
    /* Duplicate website tool */
    function oldRunner() { return 1; }
  `;
  const res = analyzeRuntimeDrift({ "runner.js": commentedOnly });
  assert.equal(res.status, "stale_pre_892bcb8");
  assert.equal(res.commit892bcb8Present, false);
});
