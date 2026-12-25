// Registers Runtime Drift and Callability Desk operations with the browser runtime.
import { DeskApp } from "./app.js";

class SiteActions {
  static registerActions(actions) {
    actions.register({
      name: "get_desk_state",
      description: "Read the currently displayed audit report, target site URL, preset key, and issue summary on this page.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false
      },
      execute() {
        return DeskApp.getState();
      }
    });

    actions.register({
      name: "load_preset",
      description: "Load one of the built-in real-world inspection presets: healthy_modern, stale_runtime_245, or stage1_mismatch_253.",
      effect: "write",
      inputSchema: {
        type: "object",
        properties: {
          presetId: {
            type: "string",
            enum: ["healthy_modern", "stale_runtime_245", "stage1_mismatch_253"]
          }
        },
        required: ["presetId"],
        additionalProperties: false
      },
      execute({ presetId }) {
        return DeskApp.loadPreset(presetId);
      }
    });

    actions.register({
      name: "audit_snapshot_json",
      description: "Audit a pasted JSON snapshot containing manifest, network, and optional runtimeFiles text.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {
          snapshotJson: {
            type: "string",
            minLength: 2,
            maxLength: 60000
          }
        },
        required: ["snapshotJson"],
        additionalProperties: false
      },
      execute({ snapshotJson }) {
        return DeskApp.auditRawSnapshot(snapshotJson);
      }
    });

    actions.register({
      name: "inspect_live_url",
      description: "Fetch and audit a public https:// Open Agentic Web site URL for runtime staleness (#245) and callability (#253).",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {
          siteUrl: {
            type: "string",
            minLength: 8,
            maxLength: 2048
          }
        },
        required: ["siteUrl"],
        additionalProperties: false
      },
      async execute({ siteUrl }) {
        return DeskApp.inspectLiveUrl(siteUrl);
      }
    });
  }
}

export const registerActions = SiteActions.registerActions;
