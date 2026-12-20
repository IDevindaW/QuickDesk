import { cookies } from "next/headers";
import { getSession } from "@/lib/auth";
import { AUDIT_EVENT_TYPES, scheduleAuditEvent } from "@/lib/auditLog";
import { classifySafeError, isJsonContentType } from "@/lib/validation";

export const CSRF_COOKIE_NAME = "csrf_token";
export const CSRF_HEADER_NAME = "x-csrf-token";

export function noStoreJson(data, init = {}) {
  const headers = new Headers(init.headers);
  headers.set("Cache-Control", "no-store, no-cache, must-revalidate, private");
  headers.set("Pragma", "no-cache");
  return Response.json(data, { ...init, headers });
}

export function createCsrfToken() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function getCsrfCookieOptions(maxAge = 60 * 60 * 2) {
  return {
    httpOnly: false, // Readable by same-origin client code for double-submit header
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge,
  };
}

export async function ensureCsrfCookie() {
  const store = await cookies();
  const existing = store.get(CSRF_COOKIE_NAME)?.value;
  if (existing && /^[a-f0-9]{64}$/i.test(existing)) {
    return existing;
  }
  const token = createCsrfToken();
  store.set(CSRF_COOKIE_NAME, token, getCsrfCookieOptions());
  return token;
}

export async function rotateCsrfCookie() {
  const store = await cookies();
  const token = createCsrfToken();
  store.set(CSRF_COOKIE_NAME, token, getCsrfCookieOptions());
  return token;
}

export async function clearCsrfCookie() {
  const store = await cookies();
  store.set(CSRF_COOKIE_NAME, "", getCsrfCookieOptions(0));
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length === 0 || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function getExpectedOrigin(request) {
  const forwardedHost = request.headers.get("x-forwarded-host")?.split(",")[0]?.trim();
  const host = forwardedHost || request.headers.get("host")?.split(",")[0]?.trim();
  const forwardedProto = request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim();
  const proto = forwardedProto || request.nextUrl?.protocol?.replace(":", "") || "https";
  if (host) {
    return `${proto}://${host}`;
  }
  return request.nextUrl?.origin || "";
}

function sanitizeLogValue(value, maxLen = 120) {
  if (typeof value !== "string") return undefined;
  return value.replace(/[\r\n\t\x00-\x1f\x7f]/g, " ").slice(0, maxLen);
}

export function logAccessDenied(
  request,
  { status, reason, userId, role, resourceId } = {}
) {
  const rawIp =
    request?.headers?.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    request?.headers?.get("x-real-ip") ||
    undefined;

  const entry = {
    timestamp: new Date().toISOString(),
    event: "ACCESS_DENIED",
    status,
    reason: sanitizeLogValue(reason, 64),
    method: sanitizeLogValue(request?.method, 16),
    path: sanitizeLogValue(request?.nextUrl?.pathname, 160),
    userId: sanitizeLogValue(userId, 64),
    role: sanitizeLogValue(role, 24),
    resourceId: sanitizeLogValue(resourceId, 64),
    ip: sanitizeLogValue(rawIp, 64),
  };
  console.warn(JSON.stringify(entry));

  // Persist access-denied events to MongoDB when running in Node.js API routes.
  // Edge/proxy contexts where Mongoose is unavailable use the console fallback above.
  if (typeof EdgeRuntime === "undefined") {
    scheduleAuditEvent({
      eventType: AUDIT_EVENT_TYPES.ACCESS_DENIED,
      userId: userId ?? null,
      userRole: role ?? null,
      resourceId: resourceId ?? null,
      outcome: "failure",
      details: {
        status,
        reason: entry.reason,
        method: entry.method,
        path: entry.path,
      },
      request,
    });
  }
}

export function verifySameOrigin(request) {
  const fetchSite = request.headers.get("sec-fetch-site");
  if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") {
    logAccessDenied(request, { status: 403, reason: "cross_site_fetch_metadata" });
    return noStoreJson({ error: "Cross-site request blocked" }, { status: 403 });
  }

  const expectedOrigin = getExpectedOrigin(request);
  const origin = request.headers.get("origin");
  if (origin) {
    if (origin !== expectedOrigin) {
      logAccessDenied(request, { status: 403, reason: "origin_mismatch" });
      return noStoreJson({ error: "Cross-origin request blocked" }, { status: 403 });
    }
    return null;
  }

  const referer = request.headers.get("referer");
  if (referer) {
    try {
      if (new URL(referer).origin !== expectedOrigin) {
        logAccessDenied(request, { status: 403, reason: "referer_mismatch" });
        return noStoreJson({ error: "Cross-origin referer blocked" }, { status: 403 });
      }
    } catch {
      logAccessDenied(request, { status: 403, reason: "invalid_referer" });
      return noStoreJson({ error: "Invalid referer header" }, { status: 403 });
    }
  }

  return null;
}

export async function verifyCsrfToken(request) {
  const store = await cookies();
  const cookieToken = store.get(CSRF_COOKIE_NAME)?.value;
  const headerToken = request.headers.get(CSRF_HEADER_NAME);

  if (!timingSafeEqualStr(cookieToken, headerToken)) {
    logAccessDenied(request, { status: 403, reason: "csrf_token_mismatch" });
    return noStoreJson({ error: "Invalid or missing CSRF token" }, { status: 403 });
  }
  return null;
}

export function requireJsonContentType(request) {
  const contentType = request.headers.get("content-type") || "";
  if (!isJsonContentType(contentType)) {
    return noStoreJson({ error: "Content-Type must be application/json" }, { status: 415 });
  }
  return null;
}

export async function protectMutationRequest(
  request,
  { requireCsrf = true, requireJson = true } = {}
) {
  const originError = verifySameOrigin(request);
  if (originError) return originError;

  if (requireCsrf) {
    const csrfError = await verifyCsrfToken(request);
    if (csrfError) return csrfError;
  }

  if (requireJson) {
    const contentTypeError = requireJsonContentType(request);
    if (contentTypeError) return contentTypeError;
  }

  return null;
}

export async function parseJsonBody(request) {
  try {
    const body = await request.json();
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return { errorResponse: noStoreJson({ error: "Invalid JSON payload" }, { status: 400 }) };
    }
    return { body };
  } catch {
    return { errorResponse: noStoreJson({ error: "Malformed JSON payload" }, { status: 400 }) };
  }
}

export function safeErrorResponse(error) {
  const { status, error: message } = classifySafeError(error);
  return noStoreJson({ error: message }, { status });
}

export async function requireAuth(request) {
  const session = await getSession();
  if (!session) {
    logAccessDenied(request, { status: 401, reason: "unauthenticated" });
    return { errorResponse: noStoreJson({ error: "Unauthorized" }, { status: 401 }) };
  }
  return { session };
}

export function requireRole(session, allowedRoles, request) {
  if (!session || !allowedRoles.includes(session.role)) {
    logAccessDenied(request, {
      status: 403,
      reason: "insufficient_role",
      userId: session?.id,
      role: session?.role,
    });
    return noStoreJson({ error: "Forbidden" }, { status: 403 });
  }
  return null;
}
