import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

// Ensure db.js module-load guard does not throw during offline unit tests.
// No database connection is opened by these unit tests.
process.env.MONGODB_URI ||= "mongodb://127.0.0.1:27017/quickdesk_unit_test";

const { default: AuditLog, AUDIT_EVENT_TYPES_LIST } = await import(
  "../src/models/AuditLog.js"
);
const {
  AUDIT_EVENT_TYPES,
  WEEKLY_REVIEW_EVENT_TYPES,
  extractSourceIp,
  recordAuditEvent,
  sanitizeDetails,
  sanitizeString,
  scheduleAuditEvent,
} = await import("../src/lib/auditLog.js");

test("AUDIT_EVENT_TYPES covers all required R5 event categories", () => {
  for (const required of [
    "AUTH_LOGIN_SUCCESS",
    "AUTH_LOGIN_FAILURE",
    "AUTH_LOGOUT",
    "AUTH_REGISTER",
    "ACCOUNT_LOCKED",
    "ACCOUNT_UNLOCKED",
    "RATE_LIMITED",
    "TICKET_CREATED",
    "TICKET_STATUS_CHANGED",
    "TICKET_DELETED",
    "ACCESS_DENIED",
    "ADMIN_ACTION",
  ]) {
    assert.equal(AUDIT_EVENT_TYPES[required], required);
    assert.ok(AUDIT_EVENT_TYPES_LIST.includes(required));
  }
});

test("WEEKLY_REVIEW_EVENT_TYPES includes LOG-08 high-priority events", () => {
  for (const evt of [
    "AUTH_LOGIN_FAILURE",
    "ACCOUNT_LOCKED",
    "TICKET_DELETED",
    "ACCESS_DENIED",
  ]) {
    assert.ok(WEEKLY_REVIEW_EVENT_TYPES.includes(evt));
  }
});

test("sanitizeDetails strips sensitive keys such as passwords, tokens, and secrets", () => {
  const dirty = {
    reason: "invalid_credentials",
    secondFactorVerified: true,
    password: "SuperSecretPassword123",
    mfaSecret: "JBSWY3DPEHPK3PXP",
    mfaCode: "123456",
    otpCode: "123456",
    recoveryCode: "abcd1234",
    jwtToken: "eyJhbGciOiJIUzI1NiJ9.xxx.yyy",
    sessionCookie: "token=abc",
    previousStatus: "open",
    newStatus: "closed",
  };

  const clean = sanitizeDetails(dirty);
  assert.equal(clean.reason, "invalid_credentials");
  assert.equal(clean.secondFactorVerified, true);
  assert.equal(clean.previousStatus, "open");
  assert.equal(clean.newStatus, "closed");
  assert.equal("password" in clean, false);
  assert.equal("mfaSecret" in clean, false);
  assert.equal("mfaCode" in clean, false);
  assert.equal("otpCode" in clean, false);
  assert.equal("recoveryCode" in clean, false);
  assert.equal("jwtToken" in clean, false);
  assert.equal("sessionCookie" in clean, false);
});

test("sanitizeString neutralizes log-injection control characters", () => {
  const injected = "bad\r\n[ADMIN] forged=true\t\x00";
  const cleaned = sanitizeString(injected, 120);
  assert.equal(cleaned.includes("\r"), false);
  assert.equal(cleaned.includes("\n"), false);
  assert.equal(cleaned.includes("\x00"), false);
});

test("extractSourceIp accepts valid platform IPs and rejects spoofed/non-IP strings", () => {
  const vercelReq = {
    headers: new Headers({
      "x-vercel-forwarded-for": "203.0.113.42, 10.0.0.1",
      "x-real-ip": "198.51.100.2",
    }),
  };
  assert.equal(extractSourceIp(vercelReq), "203.0.113.42");

  const spoofedReq = {
    headers: {
      get(name) {
        const map = {
          "x-vercel-forwarded-for": "not-an-ip\nFAKE_ENTRY",
          "x-real-ip": "<script>alert(1)</script>",
          "x-forwarded-for": "192.0.2.55",
        };
        return map[name] ?? null;
      },
    },
  };
  // Without VERCEL/TRUST_PROXY, x-forwarded-for is not trusted and invalid headers are rejected
  assert.equal(extractSourceIp(spoofedReq), null);
});

test("AuditLog schema enforces server-generated timestamp, required fields, and immutability", async () => {
  const doc = new AuditLog({
    eventType: "TICKET_STATUS_CHANGED",
    outcome: "success",
    userId: null,
    userRole: "admin",
    resourceId: "507f1f77bcf86cd799439011",
    details: { previousStatus: "open", newStatus: "in-progress" },
  });

  await doc.validate();
  assert.ok(doc.timestamp instanceof Date);
  assert.equal(AuditLog.schema.path("timestamp").options.immutable, true);
  assert.equal(AuditLog.schema.path("eventType").options.immutable, true);
  assert.equal(AuditLog.schema.path("details").options.immutable, true);

  const invalidDoc = new AuditLog({
    eventType: "NOT_A_REAL_EVENT",
    outcome: "maybe",
  });
  await assert.rejects(() => invalidDoc.validate());
});

test("AuditLog model blocks application-level update and delete operations (LOG-04)", async () => {
  await assert.rejects(
    () => AuditLog.updateOne({ _id: "507f1f77bcf86cd799439011" }, { outcome: "success" }),
    /append-only/i
  );
  await assert.rejects(
    () => AuditLog.updateMany({}, { outcome: "success" }),
    /append-only/i
  );
  await assert.rejects(
    () => AuditLog.findOneAndUpdate({}, { outcome: "success" }),
    /append-only/i
  );
  await assert.rejects(
    () => AuditLog.deleteOne({ _id: "507f1f77bcf86cd799439011" }),
    /append-only/i
  );
  await assert.rejects(() => AuditLog.deleteMany({}), /append-only/i);
  await assert.rejects(() => AuditLog.findOneAndDelete({}), /append-only/i);
});

test("recordAuditEvent safely rejects invalid event types without throwing", async () => {
  const result = await recordAuditEvent({
    eventType: "INVALID_TYPE",
    outcome: "failure",
  });
  assert.deepEqual(result, { logged: false });
});

test("scheduleAuditEvent falls back safely outside a Next.js request scope", () => {
  assert.doesNotThrow(() => {
    scheduleAuditEvent({
      eventType: "INVALID_TYPE",
      outcome: "failure",
    });
  });
});

test("Audit log API route exposes only GET (no update/delete handlers)", () => {
  const routePath = path.resolve(
    "src/app/api/admin/audit-logs/route.js"
  );
  const source = fs.readFileSync(routePath, "utf8");
  assert.match(source, /export\s+async\s+function\s+GET\s*\(/);
  assert.doesNotMatch(source, /export\s+async\s+function\s+(POST|PUT|PATCH|DELETE)\s*\(/);
  assert.match(source, /requireAuth/);
  assert.match(source, /requireRole\s*\(\s*session\s*,\s*\[\s*"admin"\s*\]/);
});
