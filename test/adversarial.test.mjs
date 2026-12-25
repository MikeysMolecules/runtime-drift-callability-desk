import test from "node:test";
import assert from "node:assert/strict";
import { auditSiteSnapshot, analyzeRuntimeDrift } from "../src/driftRules.js";
import { safeJsonParse, validatePublicHttpsUrl } from "../src/security.js";

test("adversarial: malformed JSON throws fixed error without V8 snippet leaks", () => {
  const secretToken = "SUPER_SENSITIVE_LEAK_TOKEN_99999";
  assert.throws(
    () => safeJsonParse(`{"key": ${secretToken}`),
    (err) => {
      assert.equal(err.message, "Malformed JSON");
      assert.ok(!err.message.includes(secretToken));
      return true;
    }
  );
});

test("adversarial: prototype pollution keys are rejected", () => {
  assert.throws(() => safeJsonParse('{"__proto__":{"polluted":true}}'), /Unsafe object key rejected/);
  assert.throws(() => safeJsonParse('{"constructor":{"prototype":{"x":1}}}'), /Unsafe object key rejected/);
  assert.equal(({}).polluted, undefined);
});

test("adversarial: oversized 2.5 MB JSON payload is rejected cleanly", () => {
  const huge = '{"pad":"' + "a".repeat(2.5 * 1024 * 1024) + '"}';
  assert.throws(() => safeJsonParse(huge), /2 MB safety limit/);
});

test("adversarial: 100-level deep JSON nesting is rejected cleanly", () => {
  let deep = '{"a":1}';
  for (let i = 0; i < 100; i += 1) {
    deep = '{"n":' + deep + "}";
  }
  assert.throws(() => safeJsonParse(deep), /nesting exceeds safe limit/);
});

test("adversarial: SSRF private, loopback, metadata, non-HTTPS, and credential URLs are blocked", () => {
  const blocked = [
    "http://example.com/",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "https://localhost/",
    "https://127.0.0.1/",
    "https://10.0.0.5/",
    "https://172.16.0.1/",
    "https://192.168.1.1/",
    "https://169.254.169.254/latest/meta-data/",
    "https://168.63.129.16/",
    "https://example.com:8443/",
    "https://[::1]/",
    "https://[fe80::1]/",
    "https://metadata.google.internal/",
    "https://user:pass@example.com/",
    "https://example.com/" + "a".repeat(2100)
  ];
  for (const url of blocked) {
    assert.throws(() => validatePublicHttpsUrl(url), `Expected blocked URL: ${url}`);
  }
});

test("adversarial: XSS payloads in manifest/network fields remain inert plain strings", () => {
  const xss = '<img src=x onerror=alert(1)><script>alert("xss")</script>';
  const report = auditSiteSnapshot({
    siteUrl: "https://example.com/" + xss,
    manifest: {
      brand: xss,
      networks: [{ name: xss, front_man: xss, hocon: "./net.json" }]
    },
    network: {
      tools: [{ name: xss, instructions: xss, tools: ["missing_" + xss] }]
    },
    runtimeFiles: {}
  });
  assert.equal(report.verdict, "BLOCKED");
  assert.ok(report.issues.length > 0);
});

test("adversarial: 200 KB crafted runtime string completes in under 50 ms (no ReDoS)", () => {
  const bigCrafted = "website_".repeat(25000) + "namesWebsiteToolbox";
  const t0 = performance.now();
  const res = analyzeRuntimeDrift({
    "runner.js": bigCrafted,
    "engine.js": "allow ".repeat(30000),
    "ui.js": "otk_v1_".repeat(30000)
  });
  const elapsed = performance.now() - t0;
  assert.ok(elapsed < 50, `Expected <50 ms, took ${elapsed.toFixed(2)} ms`);
  assert.equal(res.commit892bcb8Present, false);
});
