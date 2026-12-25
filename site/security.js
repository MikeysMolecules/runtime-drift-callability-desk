// Security primitives shared by Node CLI and browser workbench.
// Zero runtime dependencies; strictly linear checks; fixed error messages.

export const MAX_PAYLOAD_BYTES = 2 * 1024 * 1024;
export const MAX_JSON_DEPTH = 64;
export const MAX_URL_LENGTH = 2048;

const FORBIDDEN_KEYS = new Set(["__proto__", "prototype", "constructor"]);

function byteLengthUtf8(text) {
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder().encode(text).byteLength;
  }
  return text.length * 2;
}

function measureDepth(value, limit, depth = 0) {
  if (depth > limit) {
    throw new Error("JSON nesting exceeds safe limit");
  }
  if (value === null || typeof value !== "object") {
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      measureDepth(value[i], limit, depth + 1);
    }
    return;
  }
  const keys = Object.keys(value);
  for (let i = 0; i < keys.length; i += 1) {
    const k = keys[i];
    if (FORBIDDEN_KEYS.has(k)) {
      throw new Error("Unsafe object key rejected");
    }
    measureDepth(value[k], limit, depth + 1);
  }
}

export function sanitizePlainObject(value, maxDepth = MAX_JSON_DEPTH, depth = 0) {
  if (depth > maxDepth) {
    throw new Error("JSON nesting exceeds safe limit");
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizePlainObject(item, maxDepth, depth + 1));
  }
  const out = Object.create(null);
  const keys = Object.keys(value);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (FORBIDDEN_KEYS.has(key)) {
      throw new Error("Unsafe object key rejected");
    }
    out[key] = sanitizePlainObject(value[key], maxDepth, depth + 1);
  }
  return out;
}

export function safeJsonParse(rawText, options = {}) {
  const maxBytes = typeof options.maxBytes === "number" ? options.maxBytes : MAX_PAYLOAD_BYTES;
  const maxDepth = typeof options.maxDepth === "number" ? options.maxDepth : MAX_JSON_DEPTH;
  if (typeof rawText !== "string") {
    throw new Error("Malformed JSON");
  }
  if (byteLengthUtf8(rawText) > maxBytes) {
    throw new Error("Payload exceeds 2 MB safety limit");
  }
  let parsed;
  try {
    parsed = JSON.parse(rawText, (key, val) => {
      if (FORBIDDEN_KEYS.has(key)) {
        throw new Error("Unsafe object key rejected");
      }
      return val;
    });
  } catch (err) {
    if (err instanceof Error && err.message === "Unsafe object key rejected") {
      throw err;
    }
    throw new Error("Malformed JSON");
  }
  measureDepth(parsed, maxDepth, 0);
  return parsed;
}

function parseIpv4(host) {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const octets = [];
  for (const part of parts) {
    if (part.length === 0 || part.length > 3) return null;
    for (let i = 0; i < part.length; i += 1) {
      const code = part.charCodeAt(i);
      if (code < 48 || code > 57) return null;
    }
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) return null;
    octets.push(num);
  }
  return octets;
}

function isBlockedIpv4(octets) {
  const [a, b] = octets;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 168 && b === 63 && octets[2] === 129 && octets[3] === 16) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isBlockedIpv6(hostname) {
  const bare = hostname.startsWith("[") && hostname.endsWith("]")
    ? hostname.slice(1, -1).toLowerCase()
    : hostname.toLowerCase();
  if (!bare.includes(":")) return false;
  if (bare === "::" || bare === "::1") return true;
  if (bare.startsWith("fe80:") || bare.startsWith("fc") || bare.startsWith("fd")) return true;
  // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48) prefixes (RDD-01)
  if (bare.startsWith("64:ff9b:")) return true;
  // IPv4-mapped (::ffff:...)
  if (bare.startsWith("::ffff:")) {
    const mapped = bare.slice(7);
    const octets = parseIpv4(mapped);
    if (octets) return isBlockedIpv4(octets);
    return true;
  }
  // Deprecated IPv4-compatible IPv6 (::x.x.x.x or normalized ::xxxx:xxxx like ::7f00:1) (RDD-01)
  if (bare.startsWith("::")) {
    const tail = bare.slice(2);
    if (tail.length > 0 && !tail.includes("::")) {
      const octets = parseIpv4(tail);
      if (octets) return true;
      const groups = tail.split(":");
      if (groups.length <= 2 && groups.every((g) => g.length >= 1 && g.length <= 4 && /^[0-9a-f]+$/.test(g))) {
        return true;
      }
    }
  }
  return false;
}

export function validatePublicHttpsUrl(rawUrl, options = {}) {
  const allowLocalhost = options.allowLocalhost === true;
  if (typeof rawUrl !== "string") {
    throw new Error("URL must be a string");
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > MAX_URL_LENGTH) {
    throw new Error("URL is empty or exceeds maximum length");
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("Invalid URL format");
  }
  if (parsed.username || parsed.password) {
    throw new Error("URL credentials are not allowed");
  }
  const host = parsed.hostname.toLowerCase();
  const bareHost = host.replace(/\.+$/, "");
  const isLocalHost =
    bareHost === "localhost" ||
    bareHost === "127.0.0.1" ||
    bareHost === "[::1]" ||
    bareHost === "::1";

  if (parsed.protocol !== "https:") {
    if (!(allowLocalhost && parsed.protocol === "http:" && isLocalHost)) {
      throw new Error("Only https:// public URLs are allowed");
    }
  }

  // Scope allowLocalhost strictly to loopback hosts (RDD-06)
  const allowLoopbackOverride = allowLocalhost && isLocalHost;
  if (!allowLoopbackOverride) {
    if (parsed.port !== "" && parsed.port !== "443") {
      throw new Error("Only default HTTPS port 443 is allowed");
    }
    if (isLocalHost || bareHost.endsWith(".localhost") || bareHost.endsWith(".local") || bareHost.endsWith(".internal")) {
      throw new Error("Private or local network hosts are blocked");
    }
    if (bareHost === "metadata.google.internal" || bareHost === "metadata") {
      throw new Error("Metadata hosts are blocked");
    }
    const ipv4 = parseIpv4(bareHost);
    if (ipv4 && isBlockedIpv4(ipv4)) {
      throw new Error("Private, loopback, or metadata IP addresses are blocked");
    }
    if (isBlockedIpv6(bareHost)) {
      throw new Error("Private or loopback IPv6 addresses are blocked");
    }
  }

  return parsed.href;
}

export function normalizeSiteBaseUrl(rawUrl, options = {}) {
  const valid = validatePublicHttpsUrl(rawUrl, options);
  const url = new URL(valid);
  url.hash = "";
  url.search = "";
  if (!url.pathname.endsWith("/")) {
    const lastSeg = url.pathname.split("/").pop() || "";
    if (lastSeg.includes(".")) {
      url.pathname = url.pathname.slice(0, url.pathname.lastIndexOf("/") + 1);
    } else {
      url.pathname = url.pathname + "/";
    }
  }
  return url.href;
}
