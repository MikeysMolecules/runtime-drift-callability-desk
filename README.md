# Runtime Drift and Callability Desk

Live site: https://runtime-drift.intergalacticunlimited.com/

Published Open Agentic Web sites frequently break when partner websites try to call them because outdated browser runtimes crash with `Duplicate website tool` (#245) or static checks pass networks that the reference browser runtime refuses to load (#253). A site owner or their AI coding bot can paste any public site address into this static web desk—or run the zero-dependency `oaw-drift-check` command-line tool—to pinpoint stale runtimes, unresolved tool references, duplicate agent names (#391), and missing cross-origin headers before shipping.

## What Is Included

1. **Conforming Static Agentic Website (`site/`)**
   - Publishes `agent-manifest.json`, `runtime_drift_desk.network.json`, untouched Apache-2.0 reference browser `runtime/`, `bridge/action-bridge.html`, and Cloudflare Pages `_headers` (`Access-Control-Allow-Origin: *` on public agent files, security headers on pages, and open framing for `/bridge/*`).
   - Interactive live site inspector, paste-JSON snapshot mode, three built-in reference presets, and a framed snapshot-ready Audit Receipt card with one-click **Copy Image** (PNG via Canvas API) and **Copy Link** shareable permalinks.
   - Optional visitor-key browser assistant (`#agent-app`) wired to read-only desk actions via `site-actions.js`.
2. **Reusable Community Comparison Rules (`src/driftRules.js` + `bin/oaw-drift-check.mjs`)**
   - Zero runtime dependencies; runs identically in modern browsers and Node.js 20+.
   - Checks #245 runtime staleness (commit `892bcb8` toolbox-scoping markers: `namesWebsiteToolbox`, `siteActionName`, `websiteToolRefusal`), #253 exact reference runtime `validateNetwork()` loadability, #391 duplicate agent names, manifest `front_man` alignment, CORS headers, and bridge framing rules.

## Quick Start

### Run the local static site

```bash
npm run serve
# Opens http://127.0.0.1:8787/
```

### Run the command-line checker

```bash
node bin/oaw-drift-check.mjs https://example.pages.dev/
node bin/oaw-drift-check.mjs https://example.pages.dev/ --json
node bin/oaw-drift-check.mjs --file snapshot.json
```

### Run tests

```bash
npm test
```

## Security & Hardening

- Zero runtime npm dependencies.
- Strict `https://` URL validation blocking private, loopback, link-local, and cloud metadata IPs on live fetches.
- Fixed `Malformed JSON` error messages without parser snippet leaks, 2 MB payload size cap, 64-level JSON nesting cap, and prototype-pollution key rejection (`__proto__`, `prototype`, `constructor`).
- Browser UI builds DOM nodes strictly with `textContent` (zero `innerHTML` on untrusted inputs).

## License

- Project code: **MIT** (`LICENSE`).
- Bundled reference browser runtime under `site/runtime/`: **Apache-2.0** (upstream `cognizant-ai-labs/agentic-web`, see `site/runtime/LICENSE.txt`).
