import { AUDIT_EVENT_TYPES, recordAuditEvent, sanitizeString } from "@/lib/auditLog";

const TYPE_MAP = {
  account_locked: AUDIT_EVENT_TYPES.ACCOUNT_LOCKED,
  rate_limited: AUDIT_EVENT_TYPES.RATE_LIMITED,
  account_unlocked: AUDIT_EVENT_TYPES.ACCOUNT_UNLOCKED,
};

function maskEmail(email) {
  if (typeof email !== "string" || !email.includes("@")) return undefined;
  const [local, domain] = email.split("@");
  if (!local || !domain) return undefined;
  return `${local[0]}***@${domain}`;
}

/**
 * R2 brute-force security event hook (BF-08).
 * Persists R2 events to the centralised MongoDB audit log.
 */
export function recordSecurityEvent(event = {}) {
  const eventType = TYPE_MAP[event.type] || AUDIT_EVENT_TYPES.ADMIN_ACTION;
  const outcome =
    event.type === "account_unlocked" && event.outcome === "unlocked"
      ? "success"
      : "failure";

  void recordAuditEvent({
    eventType,
    userId: event.userId ?? null,
    userRole: event.type === "account_unlocked" && event.userId ? "admin" : null,
    sourceIp: event.ip ?? null,
    outcome,
    details: {
      rawType: sanitizeString(String(event.type || ""), 40),
      result: sanitizeString(String(event.outcome || ""), 32),
      detail: sanitizeString(String(event.detail || ""), 120),
      ...(event.email ? { target: maskEmail(event.email) } : {}),
    },
  });
}
