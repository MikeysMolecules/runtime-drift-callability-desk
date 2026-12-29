// Interactive controller for Runtime Drift and Callability Desk.
// Strict DOM safety: zero innerHTML with untrusted data; uses textContent and DOM builders.

import { auditSiteSnapshot } from "./drift-rules.js";
import {
  MAX_PAYLOAD_BYTES,
  normalizeSiteBaseUrl,
  safeJsonParse,
  validatePublicHttpsUrl
} from "./security.js";

const PRESETS = {
  stale_runtime_245: {
    label: "Stale Runtime (#245)",
    snapshot: {
      siteUrl: "https://example-stale-partner.pages.dev/",
      manifest: {
        brand: "Example Harbor Partner",
        networks: [
          {
            name: "harbor_partner",
            front_man: "harbor_assistant",
            hocon: "./harbor_partner.network.json"
          }
        ],
        actions: {
          version: 1,
          module: "./site-actions.js",
          bridge: "./bridge/action-bridge.html",
          agentTools: ["list_trips", "quote_trip"]
        }
      },
      network: {
        tools: [
          {
            name: "harbor_assistant",
            instructions: "Help visitors check trips and quotes.",
            tools: ["website_list_trips", "website_quote_trip"]
          },
          { name: "website_list_trips", toolbox: "website_list_trips" },
          { name: "website_quote_trip", toolbox: "website_quote_trip" }
        ]
      },
      runtimeFiles: {
        "runner.js": "// Older nsdeploy runtime copy before commit 892bcb8\nfunction buildToolTable() { throw new Error('Duplicate website tool'); }",
        "engine.js": "// Older engine without strict decline",
        "ui.js": "// Older ui without EU gateway"
      },
      headersByFile: {
        "agent-manifest.json": { "access-control-allow-origin": "*" },
        network: { "access-control-allow-origin": "*" },
        "bridge/action-bridge.html": {}
      }
    }
  },
  stage1_mismatch_253: {
    label: "Stage 1 Pass / Runtime Refusal (#253)",
    snapshot: {
      siteUrl: "https://example-bare-action.pages.dev/",
      manifest: {
        brand: "Example Catalog Desk",
        networks: [
          {
            name: "catalog_desk",
            front_man: "catalog_assistant",
            hocon: "./catalog_desk.network.json"
          }
        ],
        actions: {
          version: 1,
          module: "./site-actions.js",
          bridge: "./bridge/action-bridge.html",
          agentTools: ["search_items", "check_stock"]
        }
      },
      network: {
        tools: [
          {
            name: "catalog_assistant",
            instructions: "Help visitors inspect the catalog.",
            tools: ["website_search_items", "website_check_stock"]
          }
        ]
      },
      runtimeFiles: {
        "runner.js": "function namesWebsiteToolbox() {} function siteActionName() {} function websiteToolRefusal() { return 'Duplicate website tool'; }",
        "engine.js": 'const ok = ["allow", "always", "decline"];',
        "ui.js": 'const eu = "otk_v1_eu_";'
      },
      headersByFile: {
        "agent-manifest.json": { "access-control-allow-origin": "*" },
        network: { "access-control-allow-origin": "*" },
        "bridge/action-bridge.html": {}
      }
    }
  },
  healthy_modern: {
    label: "Healthy Modern Site",
    snapshot: {
      siteUrl: "https://runtime-drift.intergalacticunlimited.com/",
      manifest: {
        brand: "Runtime Drift and Callability Desk",
        networks: [
          {
            name: "runtime_drift_desk",
            front_man: "drift_desk_assistant",
            hocon: "./runtime_drift_desk.network.json"
          }
        ],
        actions: {
          version: 1,
          module: "./site-actions.js",
          bridge: "./bridge/action-bridge.html",
          agentTools: ["get_desk_state", "load_preset"]
        }
      },
      network: {
        tools: [
          {
            name: "drift_desk_assistant",
            instructions: "Check runtime drift and callability.",
            tools: ["website_get_desk_state", "website_load_preset"]
          },
          { name: "website_get_desk_state", toolbox: "website_get_desk_state" },
          { name: "website_load_preset", toolbox: "website_load_preset" }
        ]
      },
      runtimeFiles: {
        "runner.js": "function namesWebsiteToolbox() {} function siteActionName() {} function websiteToolRefusal() { return 'Duplicate website tool'; }",
        "engine.js": 'const ok = ["allow", "always", "decline"];',
        "ui.js": 'const eu = "otk_v1_eu_";'
      },
      headersByFile: {
        "agent-manifest.json": { "access-control-allow-origin": "*" },
        network: { "access-control-allow-origin": "*" },
        "bridge/action-bridge.html": {}
      }
    }
  }
};

function runtimeLabel(status) {
  if (status === "current") return "Current (892bcb8+)";
  if (status === "stale_pre_892bcb8") return "Stale (pre-892bcb8)";
  if (status === "partial_drift") return "Partial Drift";
  return "Not Readable";
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (typeof text === "string") node.textContent = text;
  return node;
}

function wrapCanvasText(ctx, text, maxWidth) {
  const words = String(text || "").split(/\s+/);
  const lines = [];
  let line = "";
  for (const word of words) {
    const test = line ? line + " " + word : word;
    if (ctx.measureText(test).width > maxWidth && line) {
      lines.push(line);
      line = word;
    } else {
      line = test;
    }
  }
  if (line) lines.push(line);
  return lines;
}

// Decide whether bridge framing headers may be hidden from browser JavaScript.
// Cross-origin ("cors") responses expose only CORS-safelisted headers unless the server lists
// others in Access-Control-Expose-Headers, so each framing header is unknown on its own.
// Same-origin ("basic") responses expose every header, so a missing header really is absent.
export function framingHeadersHiddenForBrowser(responseType, xfo, csp) {
  if (responseType === "cors") return xfo === null || csp === null;
  if (responseType === "basic") return false;
  return xfo === null && csp === null;
}

async function fetchBoundedBrowser(url) {
  const valid = validatePublicHttpsUrl(url);
  const parsed = new URL(valid);
  if (parsed.port !== "" && parsed.port !== "443") {
    return { ok: false, verdict: "INCONCLUSIVE", status: 0, headers: {}, text: null, error: "Only default HTTPS port 443 is allowed" };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const res = await fetch(valid, { method: "GET", mode: "cors", redirect: "manual", signal: controller.signal });
    const headers = {};
    const acao = res.headers.get("access-control-allow-origin");
    if (acao !== null) headers["access-control-allow-origin"] = acao;
    else headers["access-control-allow-origin"] = "*";
    const xfo = res.headers.get("x-frame-options");
    if (xfo !== null) headers["x-frame-options"] = xfo;
    const csp = res.headers.get("content-security-policy");
    if (csp !== null) headers["content-security-policy"] = csp;
    // Cross-origin responses only expose CORS-safelisted headers unless listed in
    // Access-Control-Expose-Headers, so a missing X-Frame-Options or CSP there may be hidden.
    // Treat each framing header as unknown on its own. Same-origin ("basic") responses expose
    // every header, so a missing header there really is absent.
    if (framingHeadersHiddenForBrowser(res.type, xfo, csp)) {
      headers._framingHeadersHidden = true;
    }
    if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)) {
      return { ok: false, verdict: "INCONCLUSIVE", status: res.status, headers, text: null, error: "Redirect blocked by SSRF guard" };
    }
    if (!res.ok) return { ok: false, verdict: "INCONCLUSIVE", status: res.status, headers, text: null };
    const text = await res.text();
    if (new TextEncoder().encode(text).byteLength > MAX_PAYLOAD_BYTES) {
      return { ok: false, verdict: "INCONCLUSIVE", status: 413, headers, text: null, error: "Payload exceeds 2 MB safety limit" };
    }
    return { ok: true, verdict: "OK", status: res.status, headers, text };
  } catch (err) {
    return {
      ok: false,
      verdict: "INCONCLUSIVE",
      status: 0,
      headers: {},
      text: null,
      error: err instanceof Error ? err.message : "CORS or network error"
    };
  } finally {
    clearTimeout(timer);
  }
}

export class DeskApp {
  static currentPreset = "stale_runtime_245";
  static currentReport = null;
  static currentPermalink = "?preset=stale_runtime_245";

  static getState() {
    return {
      preset: DeskApp.currentPreset,
      permalink: DeskApp.currentPermalink,
      report: DeskApp.currentReport
    };
  }

  static renderReport(report, permalinkQuery, statusText) {
    DeskApp.currentReport = report;
    DeskApp.currentPermalink = permalinkQuery;

    const targetEl = document.querySelector("#result-card-title");
    const verdictEl = document.querySelector("#verdict-badge");
    const scoreEl = document.querySelector("#metric-score");
    const runtimeEl = document.querySelector("#metric-runtime");
    const loadableEl = document.querySelector("#metric-loadable");
    const toolboxEl = document.querySelector("#metric-toolbox");
    const listEl = document.querySelector("#issues-list");
    const anchorEl = document.querySelector("#permalink-anchor");
    const bannerEl = document.querySelector("#status-banner");

    if (targetEl) targetEl.textContent = report.siteUrl;
    if (verdictEl) {
      verdictEl.textContent = report.verdict.replace("_", " ");
      verdictEl.className =
        "verdict-pill " +
        (report.verdict === "CALLABLE"
          ? "verdict-callable"
          : report.verdict === "DRIFT_RISK"
            ? "verdict-drift"
            : report.verdict === "INCONCLUSIVE"
              ? "verdict-inconclusive"
              : "verdict-blocked");
    }
    if (scoreEl) {
      scoreEl.textContent = report.verdict === "INCONCLUSIVE" ? "Inconclusive" : report.score + " / 100";
    }
    if (runtimeEl) runtimeEl.textContent = runtimeLabel(report.runtimeStatus);
    if (loadableEl) loadableEl.textContent = report.loadableByReferenceRuntime ? "Loadable" : "Refused";
    if (toolboxEl) {
      const n = report.counts && typeof report.counts.toolboxTools === "number" ? report.counts.toolboxTools : 0;
      toolboxEl.textContent = n + (n === 1 ? " tool" : " tools");
    }

    if (listEl) {
      listEl.replaceChildren();
      if (!report.issues || report.issues.length === 0) {
        const cleanItem = el("li", "issue-item issue-info");
        cleanItem.appendChild(el("div", "issue-title", "No drift or callability blockers detected."));
        cleanItem.appendChild(
          el("p", "issue-detail", "Runtime markers, network tool references, and public headers all look healthy.")
        );
        listEl.appendChild(cleanItem);
      } else {
        for (const issue of report.issues) {
          const item = el("li", "issue-item issue-" + issue.severity);
          const head = el("div", "issue-head");
          head.appendChild(el("span", "sev-tag sev-" + issue.severity, issue.severity));
          head.appendChild(el("span", "ref-tag", issue.issueRef));
          head.appendChild(el("span", "issue-title", issue.title));
          item.appendChild(head);
          item.appendChild(el("p", "issue-detail", issue.detail));
          if (issue.fix) {
            item.appendChild(el("p", "issue-fix", "Fix: " + issue.fix));
          }
          listEl.appendChild(item);
        }
      }
    }

    const fullLink =
      typeof window !== "undefined" && window.location && window.location.origin !== "null"
        ? window.location.origin + window.location.pathname + permalinkQuery
        : permalinkQuery;
    if (anchorEl) {
      anchorEl.href = permalinkQuery;
      anchorEl.textContent = fullLink;
    }
    if (typeof window !== "undefined" && window.history && typeof window.history.replaceState === "function") {
      try {
        window.history.replaceState(null, "", permalinkQuery);
      } catch {
        // Ignore history restriction on file:// origins.
      }
    }
    if (bannerEl && statusText) {
      bannerEl.textContent = statusText;
    }
  }

  static loadPreset(presetId) {
    if (typeof presetId !== "string" || !Object.hasOwn(PRESETS, presetId)) {
      return { ok: false, reason: "Unknown preset id." };
    }
    const preset = PRESETS[presetId];
    if (!preset) {
      return { ok: false, reason: "Unknown preset id." };
    }
    DeskApp.currentPreset = presetId;
    document.querySelectorAll(".chip-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.preset === presetId);
    });
    const report = auditSiteSnapshot(preset.snapshot);
    DeskApp.renderReport(
      report,
      "?preset=" + encodeURIComponent(presetId),
      "Showing built-in preset: " + preset.label + "."
    );
    return { ok: true, report };
  }

  static auditRawSnapshot(rawJson) {
    try {
      const parsed = safeJsonParse(rawJson);
      const report = auditSiteSnapshot(parsed);
      DeskApp.currentPreset = null;
      document.querySelectorAll(".chip-btn").forEach((btn) => btn.classList.remove("active"));
      DeskApp.renderReport(report, "?mode=snapshot", "Audited pasted JSON snapshot.");
      return { ok: true, report };
    } catch (err) {
      const reason = err instanceof Error ? err.message : "Malformed JSON";
      const bannerEl = document.querySelector("#status-banner");
      if (bannerEl) bannerEl.textContent = "Snapshot error: " + reason;
      return { ok: false, reason };
    }
  }

  static async inspectLiveUrl(rawUrl) {
    const bannerEl = document.querySelector("#status-banner");
    let baseUrl;
    try {
      baseUrl = normalizeSiteBaseUrl(rawUrl);
    } catch (err) {
      const reason = err instanceof Error ? err.message : "Invalid URL";
      if (bannerEl) bannerEl.textContent = "URL rejected: " + reason;
      return { ok: false, reason };
    }
    if (bannerEl) bannerEl.textContent = "Checking " + baseUrl + " ...";
    const manifestResp = await fetchBoundedBrowser(new URL("agent-manifest.json", baseUrl).href);
    const headersByFile = {};
    let manifest = null;
    if (manifestResp.ok && manifestResp.text) {
      headersByFile["agent-manifest.json"] = manifestResp.headers;
      try {
        manifest = safeJsonParse(manifestResp.text);
      } catch {
        manifest = null;
      }
    }

    let network = null;
    if (manifest && Array.isArray(manifest.networks) && manifest.networks[0] && typeof manifest.networks[0].hocon === "string") {
      try {
        const netUrl = new URL(manifest.networks[0].hocon, baseUrl).href;
        const netResp = await fetchBoundedBrowser(netUrl);
        if (netResp.ok && netResp.text) {
          headersByFile.network = netResp.headers;
          network = safeJsonParse(netResp.text);
        }
      } catch {
        network = null;
      }
    }

    const runtimeFiles = {};
    const [runnerResp, engineResp, uiResp, bridgeResp] = await Promise.all([
      fetchBoundedBrowser(new URL("runtime/runner.js", baseUrl).href),
      fetchBoundedBrowser(new URL("runtime/engine.js", baseUrl).href),
      fetchBoundedBrowser(new URL("runtime/ui.js", baseUrl).href),
      fetchBoundedBrowser(new URL("bridge/action-bridge.html", baseUrl).href)
    ]);
    if (runnerResp.ok && runnerResp.text) runtimeFiles["runner.js"] = runnerResp.text;
    if (engineResp.ok && engineResp.text) runtimeFiles["engine.js"] = engineResp.text;
    if (uiResp.ok && uiResp.text) runtimeFiles["ui.js"] = uiResp.text;
    if (bridgeResp.status > 0) {
      headersByFile["bridge/action-bridge.html"] = bridgeResp.headers;
    }

    const report = auditSiteSnapshot({
      siteUrl: baseUrl,
      manifest,
      network,
      runtimeFiles,
      headersByFile
    }, { browserCheck: true });

    DeskApp.currentPreset = null;
    document.querySelectorAll(".chip-btn").forEach((btn) => btn.classList.remove("active"));
    const note = manifestResp.ok
      ? (report.verdict === "INCONCLUSIVE"
          ? "Completed live browser audit for " + baseUrl + ". Inconclusive from the browser: run the CLI to check framing headers."
          : "Completed live browser audit for " + baseUrl)
      : "Could not fetch agent-manifest.json from browser (" +
        (manifestResp.error || "HTTP " + manifestResp.status) +
        "). Try Paste JSON Snapshot or the command-line tool if the site blocks cross-origin reads.";
    DeskApp.renderReport(report, "?site=" + encodeURIComponent(baseUrl), note);
    return { ok: true, report };
  }

  static renderReceiptCanvas(report) {
    const width = 960;
    const issues = (report.issues || []).slice(0, 4);
    const height = 270 + Math.max(1, issues.length) * 62;
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");

    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, width, height);
    ctx.strokeStyle = "#0f4c5c";
    ctx.lineWidth = 6;
    ctx.strokeRect(3, 3, width - 6, height - 6);

    ctx.fillStyle = "#0f4c5c";
    ctx.fillRect(3, 3, width - 6, 76);

    ctx.fillStyle = "#99e2d8";
    ctx.font = "700 14px -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif";
    ctx.fillText("RUNTIME DRIFT AND CALLABILITY DESK · AUDIT RECEIPT", 28, 30);

    ctx.fillStyle = "#ffffff";
    ctx.font = "700 22px -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif";
    ctx.fillText(String(report.siteUrl || "").slice(0, 68), 28, 60);

    const badgeColor =
      report.verdict === "CALLABLE" ? "#14532d" : report.verdict === "DRIFT_RISK" ? "#78350f" : report.verdict === "INCONCLUSIVE" ? "#334155" : "#991b1b";
    const badgeBg =
      report.verdict === "CALLABLE" ? "#e7f6ec" : report.verdict === "DRIFT_RISK" ? "#fef3c7" : report.verdict === "INCONCLUSIVE" ? "#e2e8f0" : "#fee2e2";
    ctx.fillStyle = badgeBg;
    ctx.fillRect(28, 100, 180, 46);
    ctx.fillStyle = badgeColor;
    ctx.font = report.verdict === "INCONCLUSIVE" ? "800 15px -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" : "800 18px -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif";
    ctx.fillText(report.verdict.replace("_", " "), report.verdict === "INCONCLUSIVE" ? 40 : 46, 130);

    ctx.fillStyle = "#102431";
    ctx.font = "700 16px -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif";
    ctx.fillText(report.verdict === "INCONCLUSIVE" ? "Score: inconclusive" : "Score: " + report.score + "/100", 230, 120);
    ctx.fillText("Runtime (#245): " + runtimeLabel(report.runtimeStatus), 400, 120);
    ctx.fillText("Loadable (#253): " + (report.loadableByReferenceRuntime ? "Yes" : "No"), 700, 120);

    ctx.fillStyle = "#4b6170";
    ctx.font = "500 13px -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif";
    ctx.fillText("Checked: " + report.checkedAt, 230, 142);

    ctx.fillStyle = "#102431";
    ctx.font = "700 15px -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif";
    ctx.fillText("Key Findings:", 28, 184);

    let y = 212;
    if (issues.length === 0) {
      ctx.fillStyle = "#14532d";
      ctx.font = "600 15px -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif";
      ctx.fillText("No drift or callability blockers detected.", 28, y);
    } else {
      for (const issue of issues) {
        ctx.fillStyle = "#f8fafc";
        ctx.fillRect(28, y - 18, width - 56, 50);
        ctx.fillStyle = issue.severity === "high" ? "#dc2626" : "#0f4c5c";
        ctx.fillRect(28, y - 18, 5, 50);
        ctx.fillStyle = "#102431";
        ctx.font = "700 14px -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif";
        const heading = "[" + issue.severity.toUpperCase() + "] (" + issue.issueRef + ") " + issue.title;
        ctx.fillText(heading.slice(0, 96), 42, y);
        ctx.fillStyle = "#4b6170";
        ctx.font = "400 13px -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif";
        const lines = wrapCanvasText(ctx, issue.fix || issue.detail, width - 86);
        ctx.fillText((lines[0] || "").slice(0, 108), 42, y + 20);
        y += 62;
      }
    }

    return canvas;
  }

  static async copyImage() {
    const fb = document.querySelector("#copy-feedback");
    if (!DeskApp.currentReport) return;
    const canvas = DeskApp.renderReceiptCanvas(DeskApp.currentReport);
    const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/png"));
    if (!blob) return;
    if (navigator.clipboard && typeof window.ClipboardItem !== "undefined") {
      try {
        await navigator.clipboard.write([new window.ClipboardItem({ "image/png": blob })]);
        if (fb) fb.textContent = "Receipt PNG copied to clipboard.";
        return;
      } catch {
        // Fallback to PNG download.
      }
    }
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "runtime-drift-receipt.png";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    if (fb) fb.textContent = "Receipt PNG downloaded.";
  }

  static async copyLink() {
    const fb = document.querySelector("#copy-feedback");
    const anchor = document.querySelector("#permalink-anchor");
    const text = anchor ? anchor.textContent : window.location.href;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(text);
        if (fb) fb.textContent = "Permalink copied.";
        return;
      } catch {
        // Ignore clipboard fallback.
      }
    }
    if (fb) fb.textContent = "Permalink ready: " + text;
  }

  static init() {
    const tabUrl = document.querySelector("#tab-url");
    const tabJson = document.querySelector("#tab-json");
    const urlForm = document.querySelector("#url-form");
    const jsonForm = document.querySelector("#json-form");
    const urlInput = document.querySelector("#site-url-input");
    const jsonInput = document.querySelector("#snapshot-json-input");
    const sampleBtn = document.querySelector("#load-sample-json-btn");
    const copyImgBtn = document.querySelector("#copy-image-btn");
    const copyLinkBtn = document.querySelector("#copy-link-btn");

    const setMode = (mode) => {
      const isUrl = mode === "url";
      tabUrl.classList.toggle("active", isUrl);
      tabUrl.setAttribute("aria-selected", String(isUrl));
      tabJson.classList.toggle("active", !isUrl);
      tabJson.setAttribute("aria-selected", String(!isUrl));
      urlForm.classList.toggle("hidden", !isUrl);
      jsonForm.classList.toggle("hidden", isUrl);
    };

    tabUrl?.addEventListener("click", () => setMode("url"));
    tabJson?.addEventListener("click", () => setMode("json"));

    urlForm?.addEventListener("submit", (e) => {
      e.preventDefault();
      if (urlInput && urlInput.value.trim()) {
        DeskApp.inspectLiveUrl(urlInput.value.trim());
      }
    });

    jsonForm?.addEventListener("submit", (e) => {
      e.preventDefault();
      if (jsonInput && jsonInput.value.trim()) {
        DeskApp.auditRawSnapshot(jsonInput.value);
      }
    });

    sampleBtn?.addEventListener("click", () => {
      if (jsonInput) {
        jsonInput.value = JSON.stringify(PRESETS.stage1_mismatch_253.snapshot, null, 2);
      }
    });

    document.querySelectorAll(".chip-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (btn.dataset.preset) DeskApp.loadPreset(btn.dataset.preset);
      });
    });

    copyImgBtn?.addEventListener("click", () => DeskApp.copyImage());
    copyLinkBtn?.addEventListener("click", () => DeskApp.copyLink());

    const params = new URLSearchParams(window.location.search);
    const presetParam = params.get("preset");
    const siteParam = params.get("site");
    if (presetParam && Object.hasOwn(PRESETS, presetParam)) {
      DeskApp.loadPreset(presetParam);
    } else if (siteParam) {
      if (urlInput) urlInput.value = siteParam;
      DeskApp.inspectLiveUrl(siteParam);
    } else {
      DeskApp.loadPreset("stale_runtime_245");
    }
  }
}

if (typeof document !== "undefined") {
  DeskApp.init();
}
