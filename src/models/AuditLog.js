import mongoose from "mongoose";

export const AUDIT_EVENT_TYPES_LIST = [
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
];

/**
 * Append-only audit log schema (LOG-01 to LOG-07).
 *
 * Application-level append-only protection:
 * - No update or delete API endpoints exist.
 * - Mongoose update/delete hooks reject modification attempts in app code.
 * - Note: This enforces append-only behaviour at the application layer and does
 *   not prevent direct database-level modifications by privileged DB admins.
 *
 * Retention (LOG-07):
 * - No automatic TTL deletion is configured so records are retained for at
 *   least 90 days without conflicting with append-only guarantees.
 */
const AuditLogSchema = new mongoose.Schema(
  {
    timestamp: {
      type: Date,
      default: () => new Date(),
      required: true,
      immutable: true,
    },
    eventType: {
      type: String,
      required: true,
      enum: AUDIT_EVENT_TYPES_LIST,
      immutable: true,
    },
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      default: null,
      immutable: true,
    },
    userRole: {
      type: String,
      enum: ["user", "admin", null],
      default: null,
      immutable: true,
    },
    sourceIp: {
      type: String,
      default: null,
      immutable: true,
    },
    resourceId: {
      type: String,
      default: null,
      immutable: true,
    },
    outcome: {
      type: String,
      required: true,
      enum: ["success", "failure"],
      immutable: true,
    },
    details: {
      type: mongoose.Schema.Types.Mixed,
      default: {},
      immutable: true,
    },
  },
  {
    versionKey: false,
    timestamps: false,
  }
);

// Indexes for efficient filtering, sorting (newest first), and pagination.
AuditLogSchema.index({ timestamp: -1 });
AuditLogSchema.index({ eventType: 1, timestamp: -1 });
AuditLogSchema.index({ outcome: 1, timestamp: -1 });
AuditLogSchema.index({ userId: 1, timestamp: -1 });

// Application-level append-only guards (LOG-04).
const APPEND_ONLY_ERROR =
  "AuditLog records are append-only and cannot be modified or deleted through the application.";

for (const hook of [
  "updateOne",
  "updateMany",
  "findOneAndUpdate",
  "replaceOne",
  "findOneAndReplace",
  "deleteOne",
  "deleteMany",
  "findOneAndDelete",
]) {
  AuditLogSchema.pre(hook, function () {
    throw new Error(APPEND_ONLY_ERROR);
  });
}

export default mongoose.models.AuditLog ||
  mongoose.model("AuditLog", AuditLogSchema);
