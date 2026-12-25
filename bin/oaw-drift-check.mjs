#!/usr/bin/env node
// CLI for Open Agentic Web runtime drift (#245) and callability (#253) checks.

import { readFile } from "node:fs/promises";
import { auditSiteSnapshot } from "../src/driftRules.js";
import { fetchSiteSnapshot } from "../src/liveFetch.js";
import { safeJsonParse } from "../src/security.js";

function sanitizeTerminalText(value) {
  return String(value ?? "")
    .replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, "");
}

function sanitizeCliError(err) {
  if (err && typeof err === "object" && typeof err.code === "string") {
    if (["ENOENT", "EISDIR", "EACCES", "ENOTDIR", "EPERM"].includes(err.code)) {
      return "Snapshot file not found or not readable";
    }
  }
  return sanitizeTerminalText(err instanceof Error ? err.message : "Error");
}

function usage() {
  console.log("Usage:");
  console.log("  oaw-drift-check <https://site.example/> [--json] [--allow-localhost]");
  console.log("  oaw-drift-check --file <snapshot.json> [--json]");
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    usage();
    process.exit(0);
  }
  const asJson = args.includes("--json");
  const allowLocalhost = args.includes("--allow-localhost");
  const fileIdx = args.indexOf("--file");

  let snapshot;
  if (fileIdx !== -1) {
    const filePath = args[fileIdx + 1];
    if (!filePath) {
      console.error("Missing path after --file");
      process.exit(2);
    }
    const raw = await readFile(filePath, "utf8");
    snapshot = safeJsonParse(raw);
  } else {
    const targetUrl = args.find((a) => !a.startsWith("--"));
    if (!targetUrl) {
      usage();
      process.exit(2);
    }
    snapshot = await fetchSiteSnapshot(targetUrl, { allowLocalhost });
  }

  const report = auditSiteSnapshot(snapshot);
  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`Site: ${sanitizeTerminalText(report.siteUrl)}`);
    console.log(`Verdict: ${sanitizeTerminalText(report.verdict)} (score ${report.score}/100)`);
    console.log(`Runtime: ${sanitizeTerminalText(report.runtimeStatus)} | commit 892bcb8: ${report.commit892bcb8Present ? "yes" : "no"}`);
    console.log(`Reference runtime loadable (#253): ${report.loadableByReferenceRuntime ? "yes" : "no"}`);
    for (const issue of report.issues) {
      console.log(`  [${sanitizeTerminalText(issue.severity).toUpperCase()}] (${sanitizeTerminalText(issue.issueRef)}) ${sanitizeTerminalText(issue.title)}`);
    }
  }
  process.exit(report.verdict === "BLOCKED" ? 1 : 0);
}

main().catch((err) => {
  console.error(sanitizeCliError(err));
  process.exit(2);
});
