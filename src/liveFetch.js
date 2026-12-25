// Read-only live public site fetcher for Node.js and browser.
// Enforces HTTPS-only SSRF protection, 2 MB streaming byte limit, and timeouts.

import {
  MAX_PAYLOAD_BYTES,
  normalizeSiteBaseUrl,
  safeJsonParse,
  validatePublicHttpsUrl
} from "./security.js";

const DEFAULT_TIMEOUT_MS = 10000;

async function readResponseTextBounded(response, maxBytes = MAX_PAYLOAD_BYTES) {
  const cl = response.headers.get("content-length");
  if (cl !== null) {
    const parsedLen = Number(cl);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      throw new Error("Response exceeds 2 MB safety limit");
    }
  }
  if (!response.body || typeof response.body.getReader !== "function") {
    const text = await response.text();
    const bytes = new TextEncoder().encode(text).byteLength;
    if (bytes > maxBytes) throw new Error("Response exceeds 2 MB safety limit");
    return text;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error("Response exceeds 2 MB safety limit");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(merged);
}

function pickHeaders(headers) {
  const out = {};
  for (const key of [
    "access-control-allow-origin",
    "x-frame-options",
    "content-security-policy",
    "content-type"
  ]) {
    const val = headers.get(key);
    if (val !== null) out[key] = val;
  }
  return out;
}

async function fetchOne(url, options = {}) {
  const validUrl = validatePublicHttpsUrl(url, options);
  const parsed = new URL(validUrl);
  if (!options.allowLocalhost && parsed.port !== "" && parsed.port !== "443") {
    throw new Error("Only default HTTPS port 443 is allowed");
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs || DEFAULT_TIMEOUT_MS);
  try {
    const res = await fetch(validUrl, {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
      headers: { Accept: "application/json, text/javascript, text/plain, */*" }
    });
    const headers = pickHeaders(res.headers);
    if (res.status >= 300 && res.status < 400) {
      return { ok: false, verdict: "INCONCLUSIVE", status: res.status, headers, text: null, error: "Redirect blocked by SSRF guard" };
    }
    if (!res.ok) {
      return { ok: false, verdict: "INCONCLUSIVE", status: res.status, headers, text: null };
    }
    const text = await readResponseTextBounded(res, MAX_PAYLOAD_BYTES);
    return { ok: true, verdict: "OK", status: res.status, headers, text };
  } catch (err) {
    return {
      ok: false,
      verdict: "INCONCLUSIVE",
      status: 0,
      headers: {},
      text: null,
      error: err instanceof Error ? err.message : "Fetch failed"
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchSiteSnapshot(rawSiteUrl, options = {}) {
  const baseUrl = normalizeSiteBaseUrl(rawSiteUrl, options);
  const manifestUrl = new URL("agent-manifest.json", baseUrl).href;
  const manifestResp = await fetchOne(manifestUrl, options);

  const headersByFile = {};
  if (manifestResp.status > 0) {
    headersByFile["agent-manifest.json"] = manifestResp.headers;
  }

  let manifest = null;
  let manifestError = null;
  if (manifestResp.ok && manifestResp.text !== null) {
    try {
      manifest = safeJsonParse(manifestResp.text);
    } catch (err) {
      manifestError = err instanceof Error ? err.message : "Malformed JSON";
    }
  } else {
    manifestError = manifestResp.error || ("HTTP " + manifestResp.status);
  }

  let network = null;
  let networkUrl = null;
  if (manifest && Array.isArray(manifest.networks) && manifest.networks[0] && typeof manifest.networks[0].hocon === "string") {
    try {
      networkUrl = new URL(manifest.networks[0].hocon, baseUrl).href;
      const netResp = await fetchOne(networkUrl, options);
      if (netResp.status > 0) headersByFile["network"] = netResp.headers;
      if (netResp.ok && netResp.text !== null) {
        network = safeJsonParse(netResp.text);
      }
    } catch {
      network = null;
    }
  }

  const runtimeFiles = {};
  const [runnerResp, engineResp, uiResp, bridgeResp] = await Promise.all([
    fetchOne(new URL("runtime/runner.js", baseUrl).href, options),
    fetchOne(new URL("runtime/engine.js", baseUrl).href, options),
    fetchOne(new URL("runtime/ui.js", baseUrl).href, options),
    fetchOne(new URL("bridge/action-bridge.html", baseUrl).href, options)
  ]);

  if (runnerResp.ok && runnerResp.text !== null) runtimeFiles["runner.js"] = runnerResp.text;
  if (engineResp.ok && engineResp.text !== null) runtimeFiles["engine.js"] = engineResp.text;
  if (uiResp.ok && uiResp.text !== null) runtimeFiles["ui.js"] = uiResp.text;
  if (bridgeResp.status > 0) headersByFile["bridge/action-bridge.html"] = bridgeResp.headers;

  return {
    siteUrl: baseUrl,
    manifestUrl,
    networkUrl,
    manifestError,
    manifest,
    network,
    runtimeFiles,
    headersByFile
  };
}
