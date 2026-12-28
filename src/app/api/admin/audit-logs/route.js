import mongoose from "mongoose";
import { connectDB } from "@/lib/db";
import AuditLog, { AUDIT_EVENT_TYPES_LIST } from "@/models/AuditLog";
import { WEEKLY_REVIEW_EVENT_TYPES } from "@/lib/auditLog";
import { noStoreJson, requireAuth, requireRole } from "@/lib/requestProtection";

export const runtime = "nodejs";

function parsePositiveInt(raw, fallback, max) {
  if (raw === null || raw === "") return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < 1) return fallback;
  return Math.min(parsed, max);
}

/**
 * Administrator-only read endpoint for audit logs (LOG-06).
 * Append-only: no POST, PUT, PATCH, or DELETE handlers are exposed.
 */
export async function GET(request) {
  const { session, errorResponse } = await requireAuth(request);
  if (errorResponse) return errorResponse;

  const roleError = requireRole(session, ["admin"], request);
  if (roleError) return roleError;

  const params = request.nextUrl.searchParams;
  const eventType = params.get("eventType")?.trim() || "";
  const outcome = params.get("outcome")?.trim() || "";
  const userId = params.get("userId")?.trim() || "";
  const weeklyReview = params.get("weeklyReview") === "true";

  const filter = {};

  if (eventType && eventType !== "all") {
    if (!AUDIT_EVENT_TYPES_LIST.includes(eventType)) {
      return noStoreJson({ error: "Invalid eventType filter" }, { status: 400 });
    }
    filter.eventType = eventType;
  } else if (weeklyReview) {
    filter.eventType = mongoose.trusted({ $in: WEEKLY_REVIEW_EVENT_TYPES });
  }

  if (outcome && outcome !== "all") {
    if (outcome !== "success" && outcome !== "failure") {
      return noStoreJson({ error: "Invalid outcome filter" }, { status: 400 });
    }
    filter.outcome = outcome;
  }

  if (userId) {
    if (userId.toLowerCase() === "anonymous" || userId.toLowerCase() === "null") {
      filter.userId = null;
    } else if (mongoose.isValidObjectId(userId) && /^[a-f0-9]{24}$/i.test(userId)) {
      filter.userId = new mongoose.Types.ObjectId(userId);
    } else {
      return noStoreJson({ error: "Invalid userId filter" }, { status: 400 });
    }
  }

  const page = parsePositiveInt(params.get("page"), 1, 10000);
  const limit = parsePositiveInt(params.get("limit"), 20, 100);
  const skip = (page - 1) * limit;

  try {
    await connectDB();
    const [logs, total] = await Promise.all([
      AuditLog.find(filter)
        .sort({ timestamp: -1 })
        .skip(skip)
        .limit(limit)
        .lean(),
      AuditLog.countDocuments(filter),
    ]);

    return noStoreJson({
      logs,
      pagination: {
        page,
        limit,
        total,
        totalPages: Math.max(1, Math.ceil(total / limit)),
      },
    });
  } catch {
    return noStoreJson(
      { error: "Unable to load audit logs." },
      { status: 500 }
    );
  }
}
