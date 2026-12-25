// Boots the official Open Agentic Web browser runtime inside the desk assistant panel.

export class AssistantMount {
  static GREETING = "I can inspect Open Agentic Web sites for stale browser runtimes (#245) and partner callability traps (#253). Ask me to check a preset, a pasted snapshot, or a public https:// URL.";

  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href
      });
      AssistantMount.engine = booted.engine;
      const needsKey = AssistantMount.needsKey(booted.engine);
      if (status) {
        status.textContent = needsKey
          ? "Optional AI chat: add your own provider key in settings below, or use the interactive desk above without any key."
          : "Assistant connected to this desk.";
      }
      return booted.engine;
    } catch (err) {
      if (status) {
        status.textContent = "The optional AI chat could not start; the deterministic desk above works offline without it.";
      }
      console.error("Assistant startup failed", err);
      return null;
    }
  }

  static needsKey(engine) {
    const r = engine && engine.manifest && engine.manifest.llm_router;
    const mock = Boolean(r && r.mock);
    const hasKey = Boolean(engine && typeof engine.hasApiKey === "function" && engine.hasApiKey());
    return !mock && !hasKey;
  }
}

AssistantMount.start();
