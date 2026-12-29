import test from "node:test";
import assert from "node:assert/strict";
import { auditSiteSnapshot } from "../src/driftRules.js";
import { auditSiteSnapshot as auditSiteSnapshotBrowserCopy } from "../site/drift-rules.js";

const SNAPSHOT = {
  siteUrl: "https://example.pages.dev/",
  manifest: { networks: [{ name: "desk", front_man: "front", hocon: "./desk.network.json" }] },
  network: { tools: [{ name: "front", instructions: "Help.", tools: [] }] },
  runtimeFiles: {
    "runner.js":
      "function namesWebsiteToolbox() {} function siteActionName() {} function websiteToolRefusal() { return 'Duplicate website tool'; }",
    "engine.js": 'const ok = ["allow", "always", "decline"];'
  },
  headersByFile: {
    "agent-manifest.json": { "access-control-allow-origin": "*" },
    network: { "access-control-allow-origin": "*" },
    "bridge/action-bridge.html": { "access-control-allow-origin": "*", _framingHeadersHidden: true }
  }
};

const CLEAR = { ...SNAPSHOT, headersByFile: { ...SNAPSHOT.headersByFile, "bridge/action-bridge.html": { "access-control-allow-origin": "*" } } };
// Bridge headers missing entirely: the .html address redirects (308) and the browser fetch gets an opaque redirect.
const MISSING = { ...SNAPSHOT, headersByFile: { "agent-manifest.json": { "access-control-allow-origin": "*" }, network: { "access-control-allow-origin": "*" } } };

test("browser check: bridge framing headers hidden by CORS are 'not checkable from the browser (run the CLI)' and give a non-passing INCONCLUSIVE verdict", () => {
  for (const audit of [auditSiteSnapshot, auditSiteSnapshotBrowserCopy]) {
    assert.equal(audit(CLEAR).verdict, "CALLABLE");
    const browser = audit(SNAPSHOT, { browserCheck: true });
    const issue = browser.issues.find((i) => i.id === "BRIDGE_FRAMING_UNKNOWN");
    assert.ok(issue, "BRIDGE_FRAMING_UNKNOWN is still reported");
    assert.equal(issue.severity, "info");
    assert.match(issue.title, /not checkable from the browser \(run the CLI\)/);
    assert.equal(browser.verdict, "INCONCLUSIVE");
    assert.equal(browser.scoreInconclusive, true);
    assert.notEqual(browser.verdict, "CALLABLE");

    const browserMissing = audit(MISSING, { browserCheck: true });
    const mi = browserMissing.issues.find((i) => i.id === "BRIDGE_FRAMING_NOT_CHECKED");
    assert.ok(mi, "BRIDGE_FRAMING_NOT_CHECKED is still reported");
    assert.equal(mi.severity, "info");
    assert.match(mi.title, /not checkable from the browser \(run the CLI\)/);
    assert.equal(browserMissing.verdict, "INCONCLUSIVE");
    assert.equal(browserMissing.scoreInconclusive, true);

    // Default (CLI and pasted snapshots) keeps the existing behavior.
    const dflt = audit(SNAPSHOT);
    assert.equal(dflt.issues.find((i) => i.id === "BRIDGE_FRAMING_UNKNOWN").severity, "warn");
    assert.equal(dflt.verdict, "DRIFT_RISK");
    assert.equal(dflt.scoreInconclusive, false);
    const dfltMissing = audit(MISSING);
    assert.equal(dfltMissing.issues.find((i) => i.id === "BRIDGE_FRAMING_NOT_CHECKED").severity, "warn");
    assert.equal(dfltMissing.verdict, "DRIFT_RISK");

    // An exposed blocking header is still BLOCKED in browser mode.
    const blocked = audit({ ...SNAPSHOT, headersByFile: { ...SNAPSHOT.headersByFile, "bridge/action-bridge.html": { "x-frame-options": "DENY" } } }, { browserCheck: true });
    assert.equal(blocked.verdict, "BLOCKED");
  }
});

test("browser check: a hidden DENY (framing headers hidden by CORS) is INCONCLUSIVE, never CALLABLE", () => {
  for (const audit of [auditSiteSnapshot, auditSiteSnapshotBrowserCopy]) {
    // A hidden DENY or SAMEORIGIN is indistinguishable from hidden absent headers: both arrive as hidden with no readable value.
    for (const hidden of ["DENY", "SAMEORIGIN", "frame-ancestors 'none'"]) {
      const snap = { ...SNAPSHOT, headersByFile: { ...SNAPSHOT.headersByFile, "bridge/action-bridge.html": { "access-control-allow-origin": "*", _framingHeadersHidden: true } } };
      const r = audit(snap, { browserCheck: true });
      assert.equal(r.verdict, "INCONCLUSIVE", hidden);
      assert.notEqual(r.verdict, "CALLABLE", hidden);
    }
  }
});

test("browser check: a redirect to a DENY page (bridge headers unreadable) is INCONCLUSIVE, never CALLABLE", () => {
  for (const audit of [auditSiteSnapshot, auditSiteSnapshotBrowserCopy]) {
    // redirect: "manual" turns a 308 into an opaque redirect, so inspectLiveUrl records no bridge headers.
    const r = audit(MISSING, { browserCheck: true });
    assert.equal(r.verdict, "INCONCLUSIVE");
    assert.notEqual(r.verdict, "CALLABLE");
    assert.ok(r.issues.some((i) => i.id === "BRIDGE_FRAMING_NOT_CHECKED"));
    // A redirect loop ends the same way.
    assert.equal(audit({ ...MISSING }, { browserCheck: true }).verdict, "INCONCLUSIVE");
  }
});

test("browser check: framing stays unknown when only one framing header is hidden (CSP exposed, X-Frame-Options hidden)", async () => {
  const { framingHeadersHiddenForBrowser } = await import("../site/app.js");
  // Cross-origin: each header unknown on its own.
  assert.equal(framingHeadersHiddenForBrowser("cors", null, "default-src 'self'"), true);
  assert.equal(framingHeadersHiddenForBrowser("cors", "DENY", null), true);
  assert.equal(framingHeadersHiddenForBrowser("cors", null, null), true);
  assert.equal(framingHeadersHiddenForBrowser("cors", "", "default-src 'self'"), false);
  // Same-origin exposes every header, so absent means absent.
  assert.equal(framingHeadersHiddenForBrowser("basic", null, "default-src 'self'"), false);

  // CSP exposed without frame-ancestors, X-Frame-Options hidden: unknown, so INCONCLUSIVE in browser mode.
  for (const audit of [auditSiteSnapshot, auditSiteSnapshotBrowserCopy]) {
    const snap = { ...SNAPSHOT, headersByFile: { ...SNAPSHOT.headersByFile, "bridge/action-bridge.html": { "access-control-allow-origin": "*", "content-security-policy": "default-src 'self'", _framingHeadersHidden: framingHeadersHiddenForBrowser("cors", null, "default-src 'self'") } } };
    const r = audit(snap, { browserCheck: true });
    assert.equal(r.verdict, "INCONCLUSIVE");
    assert.notEqual(r.verdict, "CALLABLE");
  }
});
