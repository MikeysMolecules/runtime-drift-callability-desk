import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  analyzeManifestAndCors,
  analyzeRuntimeDrift,
  auditSiteSnapshot,
  validateNetworkCallability
} from "../src/driftRules.js";
import { safeJsonParse } from "../src/security.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const MODERN_RUNTIME = {
  "runner.js":
    "function namesWebsiteToolbox() {} function siteActionName() {} function websiteToolRefusal() { return 'Duplicate website tool'; }",
  "engine.js": 'const allowed = ["allow", "always", "decline"];',
  "ui.js": 'const euPrefix = "otk_v1_eu_";'
};

const STALE_RUNTIME = {
  "runner.js": "function buildToolTable() { throw new Error('Duplicate website tool'); }",
  "engine.js": "function run() {}",
  "ui.js": "function render() {}"
};

test("detects #245 stale runtime lacking commit 892bcb8 markers", () => {
  const res = analyzeRuntimeDrift(STALE_RUNTIME);
  assert.equal(res.status, "stale_pre_892bcb8");
  assert.equal(res.commit892bcb8Present, false);
  assert.ok(res.issues.some((i) => i.id === "STALE_RUNTIME_PRE_892BCB8" && i.issueRef === "#245"));
});

test("recognizes current post-892bcb8 reference runtime", () => {
  const res = analyzeRuntimeDrift(MODERN_RUNTIME);
  assert.equal(res.status, "current");
  assert.equal(res.commit892bcb8Present, true);
  assert.equal(res.issues.length, 0);
});

test("detects #253 Stage 1 pass vs reference runtime refusal on bare website_* action", () => {
  const network = {
    tools: [
      {
        name: "catalog_assistant",
        instructions: "Answer questions about the catalog.",
        tools: ["website_search_items"]
      }
    ]
  };
  const res = validateNetworkCallability(network);
  assert.equal(res.loadableByReferenceRuntime, false);
  assert.ok(res.issues.some((i) => i.id === "RUNTIME_REFUSES_MISSING_TOOL" && i.issueRef === "#253"));
});

test("passes #253 when website_* action has matching toolbox entry", () => {
  const network = {
    tools: [
      {
        name: "catalog_assistant",
        instructions: "Answer questions about the catalog.",
        tools: ["website_search_items"]
      },
      { name: "website_search_items", toolbox: "website_search_items" }
    ]
  };
  const res = validateNetworkCallability(network);
  assert.equal(res.loadableByReferenceRuntime, true);
  assert.equal(res.usesWebsiteToolboxAgents, true);
  assert.equal(res.issues.length, 0);
});

test("detects #391 duplicate agent names", () => {
  const network = {
    tools: [
      { name: "front", instructions: "Hello", tools: [] },
      { name: "front", instructions: "Duplicate", tools: [] }
    ]
  };
  const res = validateNetworkCallability(network);
  assert.ok(res.issues.some((i) => i.id === "DUPLICATE_AGENT_NAME" && i.issueRef === "#391"));
});

test("detects missing CORS and blocked bridge framing", () => {
  const manifest = {
    networks: [{ name: "n", front_man: "f", hocon: "./n.network.json" }]
  };
  const res = analyzeManifestAndCors(manifest, {
    "agent-manifest.json": {},
    network: { "access-control-allow-origin": "https://only-one.example" },
    "bridge/action-bridge.html": { "x-frame-options": "DENY" }
  });
  assert.ok(res.issues.some((i) => i.id === "MISSING_CORS_AGENT_MANIFEST_JSON"));
  assert.ok(res.issues.some((i) => i.id === "MISSING_CORS_NETWORK"));
  assert.ok(res.issues.some((i) => i.id === "BRIDGE_FRAMING_BLOCKED"));
});

test("self-audit of our own site/ bundle passes as CALLABLE with modern runtime", async () => {
  const [manifestRaw, netRaw, runnerRaw, engineRaw, uiRaw] = await Promise.all([
    readFile(path.join(ROOT, "site/agent-manifest.json"), "utf8"),
    readFile(path.join(ROOT, "site/runtime_drift_desk.network.json"), "utf8"),
    readFile(path.join(ROOT, "site/runtime/runner.js"), "utf8"),
    readFile(path.join(ROOT, "site/runtime/engine.js"), "utf8"),
    readFile(path.join(ROOT, "site/runtime/ui.js"), "utf8")
  ]);

  const report = auditSiteSnapshot({
    siteUrl: "https://runtime-drift.intergalacticunlimited.com/",
    manifest: safeJsonParse(manifestRaw),
    network: safeJsonParse(netRaw),
    runtimeFiles: { "runner.js": runnerRaw, "engine.js": engineRaw, "ui.js": uiRaw },
    headersByFile: {
      "agent-manifest.json": { "access-control-allow-origin": "*" },
      network: { "access-control-allow-origin": "*" },
      "bridge/action-bridge.html": {}
    }
  });

  assert.equal(report.verdict, "CALLABLE");
  assert.equal(report.score, 100);
  assert.equal(report.commit892bcb8Present, true);
  assert.equal(report.loadableByReferenceRuntime, true);
});

test("site/ browser modules stay byte-identical to src/ modules", async () => {
  const [srcRules, siteRules, srcSec, siteSec] = await Promise.all([
    readFile(path.join(ROOT, "src/driftRules.js"), "utf8"),
    readFile(path.join(ROOT, "site/drift-rules.js"), "utf8"),
    readFile(path.join(ROOT, "src/security.js"), "utf8"),
    readFile(path.join(ROOT, "site/security.js"), "utf8")
  ]);
  assert.equal(srcRules, siteRules);
  assert.equal(srcSec, siteSec);
});
