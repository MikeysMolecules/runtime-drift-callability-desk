// Read-only partner bridge action for Runtime Drift and Callability Desk.
import { auditSiteSnapshot } from "../drift-rules.js";
import { safeJsonParse } from "../security.js";

export function registerActions(actions) {
  actions.register({
    name: "audit_snapshot_json",
    description: "Run deterministic Open Agentic Web runtime drift (#245) and callability (#253) checks on a JSON snapshot containing manifest, network, and optional runtimeFiles.",
    effect: "read",
    availability: "bridge",
    callerOrigins: ["*"],
    inputSchema: {
      type: "object",
      properties: {
        snapshotJson: {
          type: "string",
          description: "JSON string with manifest, network, and optional runtimeFiles keys.",
          minLength: 2,
          maxLength: 60000
        }
      },
      required: ["snapshotJson"],
      additionalProperties: false
    },
    execute({ snapshotJson }) {
      try {
        const snapshot = safeJsonParse(snapshotJson, { maxBytes: 60000 });
        return { ok: true, report: auditSiteSnapshot(snapshot) };
      } catch (err) {
        return { ok: false, reason: err instanceof Error ? err.message : "Malformed JSON" };
      }
    }
  });
}
