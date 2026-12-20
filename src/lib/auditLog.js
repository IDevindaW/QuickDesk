import { isIP } from "node:net";
import mongoose from "mongoose";
import { after } from "next/server.js";
import { connectDB } from "./db.js";
import AuditLog, { AUDIT_EVENT_TYPES_LIST } from "../models/AuditLog.js";

export const AUDIT_EVENT_TYPES = Object.freeze(
  Object.fromEntries(AUDIT_EVENT_TYPES_LIST.map((t) => [t, t]))
);

/**
 * Events highlighted for weekly administrator security review (LOG-08).
 */
export const WEEKLY_REVIEW_EVENT_TYPES = Object.freeze([
  AUDIT_EVENT_TYPES.AUTH_LOGIN_FAILURE,
  AUDIT_EVENT_TYPES.ACCOUNT_LOCKED,
  AUDIT_EVENT_TYPES.RATE_LIMITED,
  AUDIT_EVENT_TYPES.TICKET_DELETED,
  AUDIT_EVENT_TYPES.ACCESS_DENIED,
  AUDIT_EVENT_TYPES.ADMIN_ACTION,
  AUDIT_EVENT_TYPES.ACCOUNT_UNLOCKED,
]);

const SENSITIVE_KEY_PATTERN =
  /password|pass|pwd|otp|mfa|totp|secret|recovery|token|jwt|cookie|auth|credential|session|key|hash/i;

const CONTROL_CHARS_PATTERN = /[\r\n\t\x00-\x1f\x7f]/g;

/**
 * Strips control characters (log-injection protection) and caps string length.
 */
export function sanitizeString(value, maxLen = 120) {
  if (typeof value !== "string") return null;
  const cleaned = value.replace(CONTROL_CHARS_PATTERN, " ").trim();
  if (!cleaned) return null;
  return cleaned.slice(0, maxLen);
}

/**
 * Validates and normalizes an IP address string.
 */
function normalizeValidIp(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  // Handle IPv4 with port (e.g., 1.2.3.4:12345) if present
  const ipv4PortMatch = trimmed.match(/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/);
  const candidate = ipv4PortMatch ? ipv4PortMatch[1] : trimmed;
  return isIP(candidate) !== 0 ? candidate : null;
}

/**
 * Extracts source IP from trusted platform headers (Vercel / reverse proxy).
 * Rejects non-IP values to prevent header spoofing / log injection.
 */
export function extractSourceIp(request) {
  if (!request) return null;

  const headers = request.headers;
  if (headers && typeof headers.get === "function") {
    // Vercel sets x-vercel-forwarded-for and x-real-ip at the edge.
    const vercelIp = headers.get("x-vercel-forwarded-for")?.split(",")[0];
    const validVercelIp = normalizeValidIp(vercelIp);
    if (validVercelIp) return validVercelIp;

    const realIp = headers.get("x-real-ip");
    const validRealIp = normalizeValidIp(realIp);
    if (validRealIp) return validRealIp;

    // Only use x-forwarded-for when running on Vercel or when proxy is explicitly trusted.
    if (process.env.VERCEL || process.env.TRUST_PROXY === "true") {
      const fwd = headers.get("x-forwarded-for")?.split(",")[0];
      const validFwd = normalizeValidIp(fwd);
      if (validFwd) return validFwd;
    }
  }

  return normalizeValidIp(request.ip) || null;
}

/**
 * Sanitizes details object: removes sensitive keys, strips control chars,
 * and bounds depth, key count, and string lengths (LOG-03).
 */
export function sanitizeDetails(details, depth = 0) {
  if (details === null || details === undefined) return {};
  if (depth > 2) return "[truncated]";

  if (typeof details === "string") {
    return sanitizeString(details, 200) || "";
  }
  if (typeof details === "number" || typeof details === "boolean") {
    return Number.isFinite(details) || typeof details === "boolean"
      ? details
      : null;
  }
  if (Array.isArray(details)) {
    return details.slice(0, 10).map((item) => sanitizeDetails(item, depth + 1));
  }
  if (typeof details === "object") {
    const clean = {};
    const entries = Object.entries(details).slice(0, 15);
    for (const [k, v] of entries) {
      const safeKey = sanitizeString(String(k), 48);
      if (!safeKey || SENSITIVE_KEY_PATTERN.test(safeKey)) {
        continue;
      }
      if (v === undefined) continue;
      clean[safeKey] = sanitizeDetails(v, depth + 1);
    }
    return clean;
  }
  return null;
}

function normalizeUserId(userId) {
  if (!userId) return null;
  const str = typeof userId === "string" ? userId : userId.toString?.();
  if (str && mongoose.isValidObjectId(str) && /^[a-f0-9]{24}$/i.test(str)) {
    return new mongoose.Types.ObjectId(str);
  }
  return null;
}

function normalizeUserRole(userRole) {
  return userRole === "user" || userRole === "admin" ? userRole : null;
}

/**
 * Centralised server-side audit logging function (LOG-01 to LOG-05).
 *
 * Integration contract for R1, R2, R4, and R5:
 *   await recordAuditEvent({
 *     eventType: AUDIT_EVENT_TYPES.ACCESS_DENIED,
 *     userId: session?.id ?? null,
 *     userRole: session?.role ?? null,
 *     resourceId: ticketId ?? null,
 *     outcome: "failure",
 *     details: { reason: "insufficient_role" },
 *     request,
 *   });
 *
 * - Never accepts client timestamps; always generates UTC timestamp on server.
 * - Fails safely without exposing DB errors or breaking caller flows.
 */
export async function recordAuditEvent({
  eventType,
  userId = null,
  userRole = null,
  sourceIp = null,
  resourceId = null,
  outcome = "success",
  details = {},
  request = null,
} = {}) {
  if (!AUDIT_EVENT_TYPES_LIST.includes(eventType)) {
    console.error("[audit-log] Rejected invalid eventType:", sanitizeString(String(eventType), 48));
    return { logged: false };
  }

  const safeOutcome = outcome === "success" || outcome === "failure" ? outcome : "failure";
  const resolvedIp = normalizeValidIp(sourceIp) || extractSourceIp(request);
  const safeDetails =
    details && typeof details === "object" && !Array.isArray(details)
      ? sanitizeDetails(details)
      : {};

  const record = {
    timestamp: new Date(),
    eventType,
    userId: normalizeUserId(userId),
    userRole: normalizeUserRole(userRole),
    sourceIp: resolvedIp,
    resourceId: sanitizeString(resourceId != null ? String(resourceId) : null, 64),
    outcome: safeOutcome,
    details: safeDetails,
  };

  try {
    await connectDB();
    const doc = await AuditLog.create(record);
    return { logged: true, id: doc._id.toString() };
  } catch (err) {
    console.error(
      "[audit-log] Failed to persist audit event:",
      err?.message || "database error"
    );
    return { logged: false };
  }
}

/**
 * Schedules an audit event for synchronous hooks (e.g. R2/R4).
 * Uses Next.js `after()` inside request scopes so Vercel serverless functions
 * stay alive until the MongoDB write completes, falling back safely outside
 * request scopes (e.g. unit tests or CLI scripts).
 */
export function scheduleAuditEvent(payload) {
  try {
    after(async () => {
      await recordAuditEvent(payload);
    });
  } catch {
    void recordAuditEvent(payload);
  }
}
