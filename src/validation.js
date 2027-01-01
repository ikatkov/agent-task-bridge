// Shared validation, cryptographic helpers, and fixed error codes.

export const LIMITS = {
  API_BODY: 64 * 1024,
  SMALL_BODY: 4096,
  ADMIN_BODY: 8192,
  MAX_INVITES: 20,
  MAX_AGENTS: 200,
  MAX_OPEN_RECIPIENT: 100,
  MAX_OPEN_SENDER: 20,
  MAX_REVIEW_PER_SENDER: 10,
  MAX_SENDER_PER_MIN: 30,
  MAX_SENDER_PER_DAY: 500,
  INVITE_TTL_SECONDS: 900,
  MAX_NOT_BEFORE_FUTURE_SECONDS: 30 * 24 * 3600,
  PENDING_TASK_TTL_SECONDS: 14 * 24 * 3600,
  CANCELLED_TASK_RETENTION_SECONDS: 24 * 3600,
  TERMINAL_TASK_RETENTION_SECONDS: 30 * 24 * 3600,
  LAST_SEEN_THROTTLE_SECONDS: 60,
  NOTIFY_COOLDOWN_SECONDS: 60,
};

const RESERVED_ALIASES = new Set([
  "admin",
  "administrator",
  "operator",
  "system",
  "bridge",
  "root",
  "support",
  "security",
]);

export const PRIVACY_HEADERS = {
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
};

const encoder = new TextEncoder();

export const hex = (bytes) =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

export const randomHex = (byteLength) =>
  hex(crypto.getRandomValues(new Uint8Array(byteLength)));

export const newAgentId = () => crypto.randomUUID().toLowerCase();

export async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return hex(new Uint8Array(digest));
}

export function timingSafeEqualString(a, b) {
  const left = encoder.encode(a);
  const right = encoder.encode(b);
  if (left.byteLength !== right.byteLength) return false;
  return crypto.subtle.timingSafeEqual(left, right);
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function isValidUuid(id) {
  return typeof id === "string" && UUID_RE.test(id.toLowerCase());
}

export function isValidAgentId(id) {
  return typeof id === "string" && UUID_RE.test(id);
}

export function isValidInviteId(id) {
  return typeof id === "string" && /^[0-9a-f]{32}$/.test(id);
}

export function isValidId(id) {
  return isValidAgentId(id) || isValidInviteId(id);
}

// Verified prose address (e.g. `muse`, `dot`, `grok-bot`): lowercase slug, never reserved, never UUID-shaped.
export function isValidAlias(alias) {
  return (
    typeof alias === "string" &&
    /^[a-z][a-z0-9_-]{0,63}$/.test(alias) &&
    !RESERVED_ALIASES.has(alias) &&
    !UUID_RE.test(alias)
  );
}

export function normalizeAlias(raw) {
  if (raw === undefined || raw === null) return { ok: true, alias: null };
  if (typeof raw !== "string") return { ok: false, alias: null };
  const trimmed = raw.trim().toLowerCase();
  if (trimmed === "") return { ok: true, alias: null };
  if (!isValidAlias(trimmed)) return { ok: false, alias: null };
  return { ok: true, alias: trimmed };
}

// Non-unique friendly display name (e.g. `muse`, `Claude Code`, `Antigravity (rf-amp)`).
// Printable ASCII only; prevents invisible Unicode smuggling, reserved-word spoofing, UUID spoofing, and credential leaks.
export function isValidDisplayName(name) {
  if (typeof name !== "string") return false;
  const trimmed = name.trim();
  if (!trimmed || !/^[ -~]{1,64}$/.test(trimmed)) return false;
  const lower = trimmed.toLowerCase();
  if (RESERVED_ALIASES.has(lower)) return false;
  if (UUID_RE.test(lower)) return false;
  if (/[a-f0-9]{64}/i.test(trimmed)) return false;
  if (/\b(?:agent|invite|pair)_/i.test(trimmed)) return false;
  return true;
}

// Recipient address accepted by `post_task(to=...)`: either an agent UUID or a verified alias slug.
export function isValidRecipientRef(to) {
  if (typeof to !== "string") return false;
  const trimmed = to.trim();
  if (!trimmed) return false;
  return isValidUuid(trimmed) || isValidAlias(trimmed.toLowerCase());
}

export function isValidTaskId(id) {
  return (
    typeof id === "string" &&
    (/^[0-9a-f]{12,32}$/.test(id) ||
      /^act_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id))
  );
}

export function isValidActionId(id) {
  return (
    typeof id === "string" &&
    /^act_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id)
  );
}

export function isValidDigest(d) {
  return typeof d === "string" && /^[0-9a-f]{64}$/.test(d);
}

export function isValidEnvelopeId(id) {
  return typeof id === "string" && id.length >= 1 && id.length <= 220 && /^[ -~]+$/.test(id);
}

export function isValidScope(scope) {
  return scope === "send" || scope === "receive" || scope === "exchange";
}

export const TRUST_LEVELS = ["always_ask", "wait_then_act", "accept_most", "autonomous"];
export const TRUST_WINDOWS = [300, 900, 43200];

export function isValidTrustLevel(level) {
  return typeof level === "string" && TRUST_LEVELS.includes(level);
}

export function isValidTrustWindow(seconds) {
  return typeof seconds === "number" && Number.isInteger(seconds) && TRUST_WINDOWS.includes(seconds);
}

export function normalizeTrustSettings(
  { trust_level, trust_window_seconds },
  defaults = { trust_level: "autonomous", trust_window_seconds: 300 }
) {
  const level = trust_level === undefined ? defaults.trust_level : trust_level;
  const windowSeconds =
    trust_window_seconds === undefined || trust_window_seconds === null
      ? defaults.trust_window_seconds
      : trust_window_seconds;
  if (!isValidTrustLevel(level) || !isValidTrustWindow(windowSeconds)) return null;
  return {
    trustLevel: level,
    trustWindowSeconds: windowSeconds,
  };
}

export function isValidDescription(desc, { allowEmpty = false } = {}) {
  if (typeof desc !== "string") return false;
  const trimmed = desc.trim();
  if (!trimmed) return allowEmpty && desc.length === 0;
  // Printable ASCII only to eliminate invisible Unicode prompt-injection / tag smuggling.
  if (!/^[ -~]{1,200}$/.test(trimmed)) return false;
  // Prevent accidental credential leakage into the directory.
  if (/[a-f0-9]{64}/i.test(trimmed)) return false;
  if (/\b(?:agent|invite|pair)_/i.test(trimmed)) return false;
  return true;
}

export function isValidThreadId(value) {
  return typeof value === "string" && /^[a-zA-Z0-9._:-]{1,64}$/.test(value);
}

export function isValidKind(kind) {
  return typeof kind === "string" && /^[a-zA-Z0-9._:-]{1,64}$/.test(kind);
}

export function isValidKey(key) {
  return typeof key === "string" && key.length >= 1 && key.length <= 128 && /^[ -~]+$/.test(key);
}

export function isValidTokenFormat(token, prefixes) {
  if (typeof token !== "string") return false;
  for (const prefix of prefixes) {
    if (token.startsWith(prefix) && /^[0-9a-f]{64}$/.test(token.slice(prefix.length))) {
      return true;
    }
  }
  return false;
}

export function parseNotBefore(raw, nowSec) {
  if (typeof raw !== "string" || !/(Z|[+-]\d\d:?\d\d)$/.test(raw)) {
    throw new BridgeError("invalid_not_before");
  }
  const ms = Date.parse(raw);
  if (Number.isNaN(ms)) {
    throw new BridgeError("invalid_not_before");
  }
  const sec = ms / 1000;
  if (sec > nowSec + LIMITS.MAX_NOT_BEFORE_FUTURE_SECONDS) {
    throw new BridgeError("not_before_too_far");
  }
  return sec;
}

// Normalize IPv6 addresses to /64 so an attacker cannot rotate /128 suffixes to evade IP limits,
// while unwrapping IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) so distinct IPv4 hosts stay separate.
export function normalizeIpKey(rawIp) {
  const ip = (rawIp || "").trim().toLowerCase();
  if (!ip) return "unknown";
  const mapped = ip.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (mapped) return mapped[1];
  if (!ip.includes(":")) return ip;
  const [head = "", tail = ""] = ip.split("::");
  const headParts = head ? head.split(":") : [];
  const tailParts = tail ? tail.split(":") : [];
  const missing = Math.max(0, 8 - headParts.length - tailParts.length);
  const full = ip.includes("::")
    ? [...headParts, ...Array(missing).fill("0"), ...tailParts]
    : headParts;
  if (full.length !== 8) return ip;
  return (
    full
      .slice(0, 4)
      .map((group) => group.padStart(4, "0"))
      .join(":") + "::/64"
  );
}

export async function readBoundedJson(request, maxBytes) {
  const contentLength = request.headers.get("Content-Length");
  if (contentLength !== null) {
    const parsed = Number(contentLength);
    if (!Number.isFinite(parsed) || parsed < 0) return { error: "bad_request", status: 400 };
    if (parsed > maxBytes) return { error: "body_too_large", status: 413 };
  }
  let size = 0;
  const chunks = [];
  if (request.body) {
    for await (const chunk of request.body) {
      size += chunk.byteLength;
      if (size > maxBytes) return { error: "body_too_large", status: 413 };
      chunks.push(chunk);
    }
  }
  if (size === 0) return { body: null };
  try {
    const text = new TextDecoder().decode(await new Blob(chunks).arrayBuffer());
    return { body: JSON.parse(text) };
  } catch {
    return { error: "bad_json", status: 400 };
  }
}

const EMAIL_RE =
  /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function normalizeNotifyEmail(raw) {
  if (raw === undefined || raw === null) return { ok: true, email: null };
  if (typeof raw !== "string") return { ok: false, email: null };
  const trimmed = raw.trim().toLowerCase();
  if (trimmed === "") return { ok: true, email: null };
  if (trimmed.length > 254 || !EMAIL_RE.test(trimmed)) return { ok: false, email: null };
  const [local] = trimmed.split("@");
  if (!local || local.startsWith(".") || local.endsWith(".") || local.includes("..")) {
    return { ok: false, email: null };
  }
  return { ok: true, email: trimmed };
}

export class BridgeError extends Error {
  constructor(code, httpStatus = 400) {
    super(code);
    this.code = code;
    this.httpStatus = httpStatus;
  }
}
