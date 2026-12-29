// Reusable zero-dependency Open Agentic Web comparison rules.
// Detects #245 runtime staleness / Duplicate website tool drift and
// #253 Stage 1 pass vs reference runtime validateNetwork refusals.
// Runs identically in browsers (ESM) and Node.js 20+.

import { sanitizePlainObject } from "./security.js";

export const RULES_VERSION = "1.0.0";

const own = (obj, key) =>
  obj !== null && typeof obj === "object" && Object.prototype.hasOwnProperty.call(obj, key);

export function isExternalAgentRef(ref) {
  return (
    typeof ref === "string" &&
    (ref.startsWith("http://") || ref.startsWith("https://") || ref.startsWith("/"))
  );
}

export function isMcpRef(ref) {
  if (typeof ref !== "string") return true;
  if (!ref.startsWith("http://") && !ref.startsWith("https://")) return false;
  const lowered = ref.toLowerCase();
  return (
    lowered.includes("/mcp/") ||
    lowered.endsWith("/mcp") ||
    lowered.includes("//mcp.") ||
    lowered.includes(".mcp.")
  );
}

export function findFrontMan(config) {
  const tools = own(config, "tools") && Array.isArray(config.tools) ? config.tools : null;
  if (!tools || tools.length === 0) return null;
  for (const agent of tools) {
    if (!agent || typeof agent !== "object") continue;
    if (own(agent, "instructions") && agent.instructions && !own(agent, "class") && !own(agent, "toolbox")) {
      return typeof agent.name === "string" ? agent.name : null;
    }
  }
  const first = tools[0];
  return first && typeof first === "object" && typeof first.name === "string" ? first.name : null;
}

export function classifyToolRef(config, ref) {
  if (typeof ref !== "string" || isMcpRef(ref)) return "mcp";
  const tools = own(config, "tools") && Array.isArray(config.tools) ? config.tools : [];
  const names = new Set();
  for (const entry of tools) {
    if (entry && typeof entry === "object" && typeof entry.name === "string") {
      names.add(entry.name);
    }
  }
  if (isExternalAgentRef(ref) && !names.has(ref)) return "remote";
  const spec = tools.find((entry) => entry && typeof entry === "object" && entry.name === ref);
  if (!spec) return "missing";
  if (own(spec, "class") && spec.class) return "coded";
  if (own(spec, "toolbox") && spec.toolbox) return "toolbox";
  return "agent";
}

function isWebsiteToolboxSpec(spec) {
  if (!spec || typeof spec !== "object") return false;
  if (typeof spec.toolbox !== "string") return false;
  if (spec.args && typeof spec.args === "object" && spec.args.url) return false;
  return spec.toolbox.startsWith("website_");
}

function stripJsCommentsLinear(source) {
  if (typeof source !== "string" || source.length === 0) return "";
  let out = "";
  let i = 0;
  const len = source.length;
  let quote = "";
  while (i < len) {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : "";
    if (quote) {
      out += ch;
      if (ch === "\\" && i + 1 < len) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === quote) quote = "";
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < len && source[i] !== "\n") i += 1;
      out += " ";
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i + 1 < len && !(source[i] === "*" && source[i + 1] === "/")) i += 1;
      i = i + 1 < len ? i + 2 : len;
      out += " ";
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function isIdentCharCode(code) {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95 ||
    code === 36
  );
}

function hasIdentifierToken(text, token) {
  let idx = text.indexOf(token);
  while (idx !== -1) {
    const beforeOk = idx === 0 || !isIdentCharCode(text.charCodeAt(idx - 1));
    const afterIdx = idx + token.length;
    const afterOk = afterIdx >= text.length || !isIdentCharCode(text.charCodeAt(afterIdx));
    if (beforeOk && afterOk) return true;
    idx = text.indexOf(token, idx + 1);
  }
  return false;
}

function countMarkerHits(text, markers) {
  if (typeof text !== "string" || text.length === 0) return { found: [], missing: [...markers] };
  const stripped = stripJsCommentsLinear(text);
  const found = [];
  const missing = [];
  for (const marker of markers) {
    if (hasIdentifierToken(stripped, marker)) found.push(marker);
    else missing.push(marker);
  }
  return { found, missing };
}

export function analyzeRuntimeDrift(runtimeFiles = {}) {
  const runnerText = typeof runtimeFiles["runner.js"] === "string" ? runtimeFiles["runner.js"] : null;
  const engineText = typeof runtimeFiles["engine.js"] === "string" ? runtimeFiles["engine.js"] : null;
  const uiText = typeof runtimeFiles["ui.js"] === "string" ? runtimeFiles["ui.js"] : null;

  const issues = [];

  if (runnerText === null) {
    return {
      status: "not_served",
      commit892bcb8Present: false,
      markersFound: [],
      markersMissing: ["namesWebsiteToolbox", "siteActionName", "websiteToolRefusal"],
      issues: [
        {
          id: "RUNTIME_NOT_ACCESSIBLE",
          issueRef: "#245",
          severity: "warn",
          title: "Browser runtime file runtime/runner.js was not readable",
          detail:
            "Could not inspect runtime/runner.js from this snapshot or origin. Without it, callers cannot verify whether this site includes the toolbox-scoping update (commit 892bcb8).",
          fix: "Serve the official runtime/ folder publicly with Access-Control-Allow-Origin: * or paste runtime/runner.js to check staleness."
        }
      ]
    };
  }

  const toolboxMarkers = ["namesWebsiteToolbox", "siteActionName", "websiteToolRefusal"];
  const toolboxCheck = countMarkerHits(runnerText, toolboxMarkers);
  const hasDuplicateGuard = stripJsCommentsLinear(runnerText).includes("Duplicate website tool");
  const commit892bcb8Present = toolboxCheck.missing.length === 0;

  if (!commit892bcb8Present) {
    issues.push({
      id: "STALE_RUNTIME_PRE_892BCB8",
      issueRef: "#245",
      severity: "high",
      title: "Stale browser runtime lacks toolbox website-action scoping (commit 892bcb8)",
      detail:
        "runtime/runner.js is missing " +
        toolboxCheck.missing.join(", ") +
        ". Older runtimes fail with 'Duplicate website tool' when calling modern partner networks that declare website_* toolbox agents.",
      fix: "Replace site/runtime/ with a fresh unmodified copy of skills/agentify-website/runtime/ from cognizant-ai-labs/agentic-web."
    });
  }

  if (!hasDuplicateGuard) {
    issues.push({
      id: "MISSING_DUPLICATE_TOOL_GUARD",
      issueRef: "#245",
      severity: "medium",
      title: "Runtime runner.js lacks Duplicate website tool collision guard",
      detail:
        "runtime/runner.js does not contain the duplicate website tool safety check expected in the reference runtime.",
      fix: "Sync site/runtime/runner.js from the latest reference runtime."
    });
  }

  if (engineText !== null) {
    const hasStrictConsent =
      engineText.includes('"allow"') &&
      engineText.includes('"always"') &&
      engineText.includes('"decline"');
    if (!hasStrictConsent) {
      issues.push({
        id: "DRIFT_ENGINE_CONSENT",
        issueRef: "#245",
        severity: "low",
        title: "runtime/engine.js predates strict consent decline handling",
        detail:
          "Updated reference runtimes treat any unexpected consent response as decline rather than continuing.",
        fix: "Update site/runtime/engine.js from the latest reference runtime."
      });
    }
  }

  if (uiText !== null && !uiText.includes("otk_v1_eu_")) {
    issues.push({
      id: "DRIFT_UI_OTARI_EU",
      issueRef: "#245",
      severity: "low",
      title: "runtime/ui.js predates EU Otari gateway routing",
      detail:
        "Older runtime/ui.js copies send EU otk_v1_eu_ keys to the US gateway, which fails with HTTP 421.",
      fix: "Update site/runtime/ui.js from the latest reference runtime."
    });
  }

  let status = "current";
  if (!commit892bcb8Present) status = "stale_pre_892bcb8";
  else if (issues.length > 0) status = "partial_drift";

  return {
    status,
    commit892bcb8Present,
    markersFound: toolboxCheck.found,
    markersMissing: toolboxCheck.missing,
    issues
  };
}

export function validateNetworkCallability(rawNetwork, options = {}) {
  const issues = [];
  if (!rawNetwork || typeof rawNetwork !== "object" || Array.isArray(rawNetwork)) {
    return {
      loadableByReferenceRuntime: false,
      usesWebsiteToolboxAgents: false,
      frontMan: null,
      agentCount: 0,
      toolboxCount: 0,
      externalPartnerCount: 0,
      issues: [
        {
          id: "NETWORK_INVALID_ROOT",
          issueRef: "#253",
          severity: "high",
          title: "Published network file is not a valid JSON object",
          detail: "The reference runtime requires a resolved JSON object with a non-empty tools array.",
          fix: "Rebuild the network JSON with build_network.mjs and verify valid JSON output."
        }
      ]
    };
  }

  const config = sanitizePlainObject(rawNetwork);
  const manifest = options.manifest && typeof options.manifest === "object" ? options.manifest : null;
  const linkSlots = new Set(Array.isArray(options.linkSlots) ? options.linkSlots : []);

  const tools = own(config, "tools") && Array.isArray(config.tools) ? config.tools : null;
  if (!tools || tools.length === 0) {
    issues.push({
      id: "NETWORK_EMPTY_TOOLS",
      issueRef: "#253",
      severity: "high",
      title: "Network tools array is missing or empty",
      detail: "validate_network() refuses networks without a non-empty top-level tools array.",
      fix: "Publish at least one front-man agent inside the top-level tools array."
    });
    return {
      loadableByReferenceRuntime: false,
      usesWebsiteToolboxAgents: false,
      frontMan: null,
      agentCount: 0,
      toolboxCount: 0,
      externalPartnerCount: 0,
      issues
    };
  }

  const seenNames = new Map();
  let agentCount = 0;
  let toolboxCount = 0;
  let externalPartnerCount = 0;
  const websiteToolboxNames = new Set();

  for (let i = 0; i < tools.length; i += 1) {
    const entry = tools[i];
    if (!entry || typeof entry !== "object") {
      issues.push({
        id: "NETWORK_INVALID_TOOL_ENTRY",
        issueRef: "#253",
        severity: "high",
        title: "Non-object entry in network tools array",
        detail: "Entry at tools[" + i + "] is not an object.",
        fix: "Remove or replace malformed entries in tools[]."
      });
      continue;
    }

    if (typeof entry.name !== "string" || entry.name.trim().length === 0) {
      issues.push({
        id: "AGENT_MISSING_NAME",
        issueRef: "#253",
        severity: "high",
        title: "Agent or tool entry is missing a name",
        detail: "Entry at tools[" + i + "] lacks a non-empty string name; validate_shape() refuses it.",
        fix: "Give every entry in tools[] a unique string name."
      });
      continue;
    }

    const prevCount = seenNames.get(entry.name) || 0;
    seenNames.set(entry.name, prevCount + 1);
    if (prevCount === 1) {
      issues.push({
        id: "DUPLICATE_AGENT_NAME",
        issueRef: "#391",
        severity: "high",
        title: "Duplicate agent or tool name '" + entry.name + "'",
        detail:
          "Multiple entries in tools[] share the name '" +
          entry.name +
          "'. The reference runtime silently shadows earlier definitions (#391).",
        fix: "Ensure every agent and toolbox entry in tools[] has a unique name."
      });
    }

    const isCoded = Boolean(own(entry, "class") && entry.class);
    const isToolbox = !isCoded && Boolean(own(entry, "toolbox") && entry.toolbox);
    if (isToolbox) {
      toolboxCount += 1;
      if (isWebsiteToolboxSpec(entry)) {
        websiteToolboxNames.add(entry.name);
      }
      if (Array.isArray(entry.tools) && entry.tools.length > 0) {
        issues.push({
          id: "TOOLBOX_LISTS_TOOLS",
          issueRef: "#253",
          severity: "medium",
          title: "Toolbox tool '" + entry.name + "' declares a nested tools array",
          detail:
            "Neuro SAN forbids toolbox tools from listing child tools because they execute directly.",
          fix: "Move child tool references onto an agent node instead of the toolbox entry."
        });
      }
    } else if (!isCoded) {
      agentCount += 1;
    }
  }

  const frontMan = findFrontMan(config);
  if (!frontMan) {
    issues.push({
      id: "NO_FRONT_MAN",
      issueRef: "#253",
      severity: "high",
      title: "No front-man agent found",
      detail: "validate_front_man() could not locate an entry agent.",
      fix: "Add an agent with instructions and no class/toolbox property."
    });
  }

  if (manifest && Array.isArray(manifest.networks) && manifest.networks.length > 0) {
    const manifestFront = manifest.networks[0] && manifest.networks[0].front_man;
    if (typeof manifestFront === "string" && manifestFront.trim()) {
      const fmSpec = tools.find((t) => t && t.name === manifestFront);
      if (!fmSpec) {
        issues.push({
          id: "MANIFEST_FRONT_MAN_MISSING",
          issueRef: "#253",
          severity: "high",
          title: "Manifest front_man '" + manifestFront + "' not found in network tools[]",
          detail:
            "agent-manifest.json declares front_man '" +
            manifestFront +
            "', which does not exist in the published network.",
          fix: "Align agent-manifest.json networks[0].front_man with an actual agent name in the network JSON."
        });
      } else if (fmSpec.class || fmSpec.toolbox) {
        issues.push({
          id: "MANIFEST_FRONT_MAN_IS_TOOL",
          issueRef: "#253",
          severity: "high",
          title: "Manifest front_man '" + manifestFront + "' is a tool, not an agent",
          detail: "Neuro SAN refuses a front_man that has a class or toolbox property.",
          fix: "Point front_man to an agent node with instructions and no class/toolbox field."
        });
      }
    }
  }

  // Exact #253 check: run reference runtime classify_tool() over every agent's tools[]
  const missingRefs = [];
  const bareSiteActionRefs = [];
  for (const agent of tools) {
    if (!agent || typeof agent !== "object" || !Array.isArray(agent.tools)) continue;
    const owner = typeof agent.name === "string" ? agent.name : "<unnamed>";
    for (const ref of agent.tools) {
      if (typeof ref !== "string") {
        issues.push({
          id: "NETWORK_INVALID_TOOL_REF",
          issueRef: "#253",
          severity: "high",
          title: "Agent '" + owner + "' contains a non-string tool reference",
          detail:
            "agent.tools contains a non-string entry (" +
            (ref === null ? "null" : typeof ref) +
            "). The reference runtime throws when inspecting non-string tool references.",
          fix: "Replace non-string entries in agent.tools with valid string agent/tool names or https:// URLs."
        });
        continue;
      }
      const kind = classifyToolRef(config, ref);
      if (kind === "remote") {
        externalPartnerCount += 1;
      } else if (kind === "missing" && !linkSlots.has(ref)) {
        missingRefs.push({ owner, ref: String(ref) });
        if (ref.startsWith("website_") || !ref.includes("/")) {
          bareSiteActionRefs.push({ owner, ref });
        }
      }
    }
  }

  if (missingRefs.length > 0) {
    const sample = missingRefs
      .slice(0, 5)
      .map((m) => m.owner + " -> " + m.ref)
      .join(", ");
    const hasWebsitePrefix = bareSiteActionRefs.some((m) => m.ref.startsWith("website_"));
    issues.push({
      id: "RUNTIME_REFUSES_MISSING_TOOL",
      issueRef: "#253",
      severity: "high",
      title:
        "Reference runtime validateNetwork() refuses " +
        missingRefs.length +
        " unresolved tool reference" +
        (missingRefs.length === 1 ? "" : "s"),
      detail:
        "Stage 1 files-only checks can pass bare site action names, but the browser runtime's validate_missing_nodes() rejects them at load time: " +
        sample +
        (missingRefs.length > 5 ? " (+" + (missingRefs.length - 5) + " more)" : "") +
        ".",
      fix: hasWebsitePrefix
        ? 'Add a toolbox entry {"name": "website_<action>", "toolbox": "website_<action>"} in tools[] for each referenced site action (or rebuild with build_network.mjs).'
        : "Ensure every name in agent.tools exists in top-level tools[], is a valid https:// partner URL, or is declared as a link slot."
    });
  }

  // Check manifest.actions.agentTools alignment
  const declaredAgentTools =
    manifest && manifest.actions && Array.isArray(manifest.actions.agentTools)
      ? manifest.actions.agentTools.filter((x) => typeof x === "string")
      : [];
  const undeclaredToolboxActions = [];
  for (const tbName of websiteToolboxNames) {
    const actionName = tbName.slice("website_".length);
    if (declaredAgentTools.length > 0 && !declaredAgentTools.includes(actionName)) {
      undeclaredToolboxActions.push(actionName);
    }
  }
  if (undeclaredToolboxActions.length > 0) {
    issues.push({
      id: "UNDECLARED_MANIFEST_AGENT_TOOL",
      issueRef: "#253",
      severity: "medium",
      title: "Network references website_* actions missing from manifest actions.agentTools",
      detail:
        "These toolbox actions will be skipped by websiteToolRefusal(): " +
        undeclaredToolboxActions.join(", ") +
        ".",
      fix: "Add those action names to actions.agentTools in agent-manifest.json."
    });
  }

  const usesWebsiteToolboxAgents = websiteToolboxNames.size > 0;
  const loadableByReferenceRuntime = !issues.some(
    (i) =>
      i.id === "NETWORK_EMPTY_TOOLS" ||
      i.id === "AGENT_MISSING_NAME" ||
      i.id === "NO_FRONT_MAN" ||
      i.id === "RUNTIME_REFUSES_MISSING_TOOL" ||
      i.id === "NETWORK_INVALID_TOOL_REF"
  );

  return {
    loadableByReferenceRuntime,
    usesWebsiteToolboxAgents,
    websiteToolboxCount: websiteToolboxNames.size,
    frontMan,
    agentCount,
    toolboxCount,
    externalPartnerCount,
    issues
  };
}

export function analyzeManifestAndCors(rawManifest, headersByFile = {}, browserCheck = false) {
  const issues = [];
  if (!rawManifest || typeof rawManifest !== "object" || Array.isArray(rawManifest)) {
    issues.push({
      id: "MANIFEST_MISSING_OR_INVALID",
      issueRef: "Stage 1",
      severity: "high",
      title: "agent-manifest.json is missing or invalid",
      detail: "Every Open Agentic Web site must publish a valid agent-manifest.json at its site root.",
      fix: "Publish agent-manifest.json with a networks[] array containing name, front_man, and hocon."
    });
    return { manifestValid: false, networkPath: null, issues };
  }

  const manifest = sanitizePlainObject(rawManifest);
  const networks = Array.isArray(manifest.networks) ? manifest.networks : [];
  if (networks.length === 0) {
    issues.push({
      id: "MANIFEST_NO_NETWORKS",
      issueRef: "Stage 1",
      severity: "high",
      title: "agent-manifest.json has no entries in networks[]",
      detail: "Callers discover the agent network from networks[0].",
      fix: "Add at least one object with name, front_man, and hocon to networks[]."
    });
  }

  const isPlainObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
  const firstNet = networks.length > 0 && isPlainObj(networks[0]) ? networks[0] : null;
  const networkPath = firstNet && typeof firstNet.hocon === "string" ? firstNet.hocon : null;

  for (let i = 0; i < networks.length; i += 1) {
    if (!isPlainObj(networks[i])) {
      issues.push({
        id: "MANIFEST_NETWORK_ENTRY_INVALID",
        issueRef: "Stage 1",
        severity: "high",
        title: "agent-manifest.json networks[" + i + "] is not a valid object",
        detail:
          "Every entry in manifest.networks[] must be an object containing name, front_man, and hocon.",
        fix: "Replace networks[" + i + "] with a valid network descriptor object."
      });
    }
  }

  if (firstNet) {
    for (const field of ["name", "front_man", "hocon"]) {
      if (typeof firstNet[field] !== "string" || firstNet[field].trim().length === 0) {
        issues.push({
          id: "MANIFEST_MISSING_" + field.toUpperCase(),
          issueRef: "Stage 1",
          severity: "high",
          title: "agent-manifest.json networks[0] is missing '" + field + "'",
          detail: "Stage 1 conformance requires name, front_man, and hocon on every network entry.",
          fix: "Set networks[0]." + field + " in agent-manifest.json."
        });
      }
    }
  }

  const validHeadersMap = isPlainObj(headersByFile);
  let corsUncheckedEmitted = false;

  const checkCorsHeader = (fileKey, label) => {
    const hdrs = validHeadersMap ? headersByFile[fileKey] : null;
    if (!isPlainObj(hdrs)) {
      if (!corsUncheckedEmitted) {
        corsUncheckedEmitted = true;
        issues.push({
          id: "CORS_NOT_CHECKED",
          issueRef: "Stage 1",
          severity: "warn",
          title: "Cross-origin response headers were not supplied for " + label,
          detail:
            "headersByFile is missing or malformed for " +
            label +
            ", so Access-Control-Allow-Origin: * could not be verified.",
          fix: "Run the live URL check or include headersByFile in the snapshot to verify CORS."
        });
      }
      return;
    }
    const acao = String(hdrs["access-control-allow-origin"] || hdrs["Access-Control-Allow-Origin"] || "");
    if (acao.trim() !== "*") {
      issues.push({
        id: "MISSING_CORS_" + fileKey.replace(/[^a-zA-Z0-9]/g, "_").toUpperCase(),
        issueRef: "Stage 1",
        severity: "high",
        title: label + " is missing Access-Control-Allow-Origin: *",
        detail:
          "Browser callers on partner origins cannot read " +
          label +
          " without Access-Control-Allow-Origin: * (got '" +
          (acao || "none") +
          "').",
        fix: "Add Access-Control-Allow-Origin: * for public agent files in Cloudflare Pages _headers or server config."
      });
    }
  };

  checkCorsHeader("agent-manifest.json", "agent-manifest.json");
  checkCorsHeader("network", "Published network JSON");

  const bridgeHdrs = validHeadersMap ? headersByFile["bridge/action-bridge.html"] : null;
  if (!isPlainObj(bridgeHdrs) && browserCheck) {
    issues.push({
      id: "BRIDGE_FRAMING_NOT_CHECKED",
      issueRef: "Stage 1",
      severity: "info",
      title: "Action bridge framing headers: not checkable from the browser (run the CLI)",
      detail:
        "The browser could not read the response headers of bridge/action-bridge.html (for example, the .html address redirects and a browser fetch with redirect protection cannot follow it), so bridge frameability was not verified. This is not counted as a risk or a pass.",
      fix: "Run the Node CLI (oaw-drift-check <url>) to inspect raw X-Frame-Options and CSP framing headers."
    });
  } else if (!isPlainObj(bridgeHdrs)) {
    issues.push({
      id: "BRIDGE_FRAMING_NOT_CHECKED",
      issueRef: "Stage 1",
      severity: "warn",
      title: "Action bridge framing headers were not supplied",
      detail:
        "headersByFile['bridge/action-bridge.html'] is missing or malformed, so frameability of bridge/action-bridge.html was not verified.",
      fix: "Fetch bridge/action-bridge.html or include its response headers in headersByFile."
    });
  } else {
    const xfo = String(bridgeHdrs["x-frame-options"] || bridgeHdrs["X-Frame-Options"] || "").trim();
    const csp = String(bridgeHdrs["content-security-policy"] || bridgeHdrs["Content-Security-Policy"] || "").toLowerCase();
    const blocksFrame =
      xfo.length > 0 ||
      csp.includes("frame-ancestors 'none'") ||
      csp.includes("frame-ancestors 'self'");
    if (blocksFrame) {
      issues.push({
        id: "BRIDGE_FRAMING_BLOCKED",
        issueRef: "Stage 1",
        severity: "high",
        title: "Action bridge framing is blocked by X-Frame-Options or CSP frame-ancestors",
        detail:
          "Partner sites load bridge/action-bridge.html in a hidden frame to run read-only site actions.",
        fix: "Remove X-Frame-Options and restrictive frame-ancestors on /bridge/* paths."
      });
    } else if (bridgeHdrs._framingHeadersHidden === true && browserCheck) {
      issues.push({
        id: "BRIDGE_FRAMING_UNKNOWN",
        issueRef: "Stage 1",
        severity: "info",
        title: "Action bridge framing headers: not checkable from the browser (run the CLI)",
        detail:
          "Browsers do not expose X-Frame-Options or Content-Security-Policy to cross-origin JavaScript unless listed in Access-Control-Expose-Headers, so bridge frameability could not be confirmed from the browser. This is not counted as a risk or a pass.",
        fix: "Run the Node CLI (oaw-drift-check <url>) to inspect raw X-Frame-Options and CSP framing headers."
      });
    } else if (bridgeHdrs._framingHeadersHidden === true) {
      issues.push({
        id: "BRIDGE_FRAMING_UNKNOWN",
        issueRef: "Stage 1",
        severity: "warn",
        title: "Action bridge framing headers are unknown (hidden by browser CORS)",
        detail:
          "Browsers do not expose X-Frame-Options or Content-Security-Policy to cross-origin JavaScript unless listed in Access-Control-Expose-Headers, so bridge frameability could not be confirmed from the browser.",
        fix: "Run the Node CLI (oaw-drift-check <url>) to inspect raw X-Frame-Options and CSP framing headers."
      });
    }
  }

  return {
    manifestValid: !issues.some((i) => i.id.startsWith("MANIFEST_")),
    networkPath,
    issues
  };
}

export function auditSiteSnapshot(snapshot, options = {}) {
  // Browser live checks pass { browserCheck: true }: header checks the browser cannot see
  // are reported as not checkable and count as neither risk nor pass. Default behavior is unchanged.
  const browserCheck = Boolean(options && typeof options === "object" && options.browserCheck === true);
  const safeSnap = snapshot && typeof snapshot === "object" ? snapshot : {};
  const siteUrl = typeof safeSnap.siteUrl === "string" ? safeSnap.siteUrl : "pasted-snapshot";
  const manifestRes = analyzeManifestAndCors(safeSnap.manifest, safeSnap.headersByFile || {}, browserCheck);
  const runtimeRes = analyzeRuntimeDrift(safeSnap.runtimeFiles || {});
  const networkRes = validateNetworkCallability(safeSnap.network, {
    manifest: safeSnap.manifest,
    linkSlots: safeSnap.linkSlots || []
  });

  const issues = [...manifestRes.issues, ...runtimeRes.issues, ...networkRes.issues];

  // Cross-check #245 partner compatibility warning (informational when site itself is modern)
  if (networkRes.usesWebsiteToolboxAgents && runtimeRes.commit892bcb8Present) {
    issues.push({
      id: "PARTNER_DRIFT_ADVISORY",
      issueRef: "#245",
      severity: "info",
      title: "Uses modern website_* toolbox agents (requires post-892bcb8 partner runtimes)",
      detail:
        "This site is up to date, but partner sites still serving older pre-892bcb8 runtimes will hit 'Duplicate website tool' when calling its " +
        networkRes.websiteToolboxCount +
        " website_* toolbox action" +
        (networkRes.websiteToolboxCount === 1 ? "" : "s") +
        ".",
      fix: "Share this audit link with partner site owners so they can update their runtime/ folder."
    });
  } else if (networkRes.usesWebsiteToolboxAgents && runtimeRes.status === "stale_pre_892bcb8") {
    issues.push({
      id: "SELF_RUNTIME_NETWORK_MISMATCH",
      issueRef: "#245",
      severity: "high",
      title: "Self-mismatch: network uses website_* toolbox agents, but runtime/ is pre-892bcb8",
      detail:
        "The published network expects toolbox-scoped website_* actions, while the site's own runtime/runner.js lacks commit 892bcb8 and will throw 'Duplicate website tool'.",
      fix: "Upgrade site/runtime/ immediately to match the rebuilt network JSON."
    });
  }

  let penalty = 0;
  for (const issue of issues) {
    if (issue.severity === "high") penalty += 30;
    else if (issue.severity === "medium") penalty += 15;
    else if (issue.severity === "warn") penalty += 10;
    else if (issue.severity === "low") penalty += 5;
  }
  const score = Math.max(0, 100 - penalty);

  const hasBlocker = issues.some((i) => i.severity === "high");
  const hasRisk = issues.some((i) => i.severity === "medium" || i.severity === "warn" || i.severity === "low");

  let verdict = "CALLABLE";
  if (hasBlocker) verdict = "BLOCKED";
  else if (hasRisk) verdict = "DRIFT_RISK";

  // Browser mode only: if bridge framing could not be checked from the browser and nothing else
  // failed, the result is not a pass. A hidden blocking header cannot be ruled out, so report
  // INCONCLUSIVE instead of CALLABLE. Default mode (CLI, pasted snapshots, presets) is unchanged.
  const framingUncheckedInBrowser =
    browserCheck &&
    issues.some((i) => i.id === "BRIDGE_FRAMING_UNKNOWN" || i.id === "BRIDGE_FRAMING_NOT_CHECKED");
  if (verdict === "CALLABLE" && framingUncheckedInBrowser) {
    verdict = "INCONCLUSIVE";
  }

  return {
    rulesVersion: RULES_VERSION,
    siteUrl,
    verdict,
    score,
    scoreInconclusive: verdict === "INCONCLUSIVE",
    runtimeStatus: runtimeRes.status,
    commit892bcb8Present: runtimeRes.commit892bcb8Present,
    loadableByReferenceRuntime: networkRes.loadableByReferenceRuntime,
    usesWebsiteToolboxAgents: networkRes.usesWebsiteToolboxAgents,
    frontMan: networkRes.frontMan,
    counts: {
      agents: networkRes.agentCount,
      toolboxTools: networkRes.toolboxCount,
      externalPartners: networkRes.externalPartnerCount,
      high: issues.filter((i) => i.severity === "high").length,
      medium: issues.filter((i) => i.severity === "medium").length,
      lowOrWarn: issues.filter((i) => i.severity === "low" || i.severity === "warn").length,
      info: issues.filter((i) => i.severity === "info").length
    },
    issues,
    checkedAt: new Date().toISOString()
  };
}
