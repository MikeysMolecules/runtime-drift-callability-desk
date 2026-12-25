#!/usr/bin/env node
// Local static server for site/ applying Cloudflare Pages _headers rules.

import http from "node:http";
import { readFile, stat } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITE_DIR = path.resolve(__dirname, "..", "site");
const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || "127.0.0.1";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8"
};

function headersForPath(urlPath) {
  const base = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()"
  };
  const isBridge = urlPath.startsWith("/bridge/");
  const isPublicAgentAsset =
    urlPath === "/agent-manifest.json" ||
    urlPath === "/links.json" ||
    urlPath === "/agent-mcp.json" ||
    urlPath.endsWith(".network.json") ||
    urlPath.startsWith("/.well-known/") ||
    urlPath.startsWith("/runtime/") ||
    urlPath.startsWith("/bridge/") ||
    urlPath === "/site-actions.js" ||
    urlPath === "/drift-rules.js" ||
    urlPath === "/security.js";

  if (isPublicAgentAsset) {
    base["Access-Control-Allow-Origin"] = "*";
  }
  if (!isBridge) {
    base["X-Frame-Options"] = "SAMEORIGIN";
  }
  return base;
}

const server = http.createServer(async (req, res) => {
  try {
    const reqUrl = new URL(req.url || "/", `http://${HOST}:${PORT}`);
    let pathname = decodeURIComponent(reqUrl.pathname);
    if (pathname.endsWith("/")) pathname += "index.html";
    const resolved = path.resolve(SITE_DIR, "." + pathname);
    if (!resolved.startsWith(SITE_DIR + path.sep) && resolved !== SITE_DIR) {
      res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Forbidden");
      return;
    }
    const info = await stat(resolved);
    if (!info.isFile()) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }
    const ext = path.extname(resolved).toLowerCase();
    const hdrs = {
      "Content-Type": MIME[ext] || "application/octet-stream",
      ...headersForPath(pathname)
    };
    const body = await readFile(resolved);
    res.writeHead(200, hdrs);
    res.end(body);
  } catch {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not Found");
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Runtime Drift Desk serving ${SITE_DIR} at http://${HOST}:${PORT}/`);
});
