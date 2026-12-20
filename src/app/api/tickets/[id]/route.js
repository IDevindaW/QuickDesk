import mongoose from "mongoose";
import { connectDB } from "@/lib/db";
import Ticket from "@/models/Ticket";
import { AUDIT_EVENT_TYPES, recordAuditEvent } from "@/lib/auditLog";
import {
  logAccessDenied,
  noStoreJson,
  parseJsonBody,
  protectMutationRequest,
  requireAuth,
  requireRole,
} from "@/lib/requestProtection";

const ALLOWED_STATUSES = new Set(["open", "in-progress", "closed"]);

function validateTicketId(id) {
  if (!id || !mongoose.isValidObjectId(id)) {
    return noStoreJson({ error: "Invalid ticket ID" }, { status: 400 });
  }
  return null;
}

export async function GET(request, { params }) {
  const { session, errorResponse } = await requireAuth(request);
  if (errorResponse) return errorResponse;

  const { id } = await params;
  const idError = validateTicketId(id);
  if (idError) return idError;

  await connectDB();
  const ticket = await Ticket.findById(id);
  if (!ticket) return noStoreJson({ error: "Not found" }, { status: 404 });

  if (session.role !== "admin" && ticket.createdBy.toString() !== session.id) {
    logAccessDenied(request, {
      status: 403,
      reason: "idor_ownership_mismatch",
      userId: session.id,
      role: session.role,
      resourceId: id,
    });
    return noStoreJson({ error: "Forbidden" }, { status: 403 });
  }

  return noStoreJson(ticket);
}

export async function PATCH(request, { params }) {
  const guardError = await protectMutationRequest(request, {
    requireCsrf: true,
    requireJson: true,
  });
  if (guardError) return guardError;

  const { session, errorResponse: authError } = await requireAuth(request);
  if (authError) return authError;

  const roleError = requireRole(session, ["admin"], request);
  if (roleError) return roleError;

  const { id } = await params;
  const idError = validateTicketId(id);
  if (idError) return idError;

  const { body, errorResponse: bodyError } = await parseJsonBody(request);
  if (bodyError) return bodyError;

  const { status } = body;
  if (typeof status !== "string" || !ALLOWED_STATUSES.has(status)) {
    return noStoreJson({ error: "Invalid status value" }, { status: 400 });
  }

  await connectDB();
  const existing = await Ticket.findById(id).select("status");
  if (!existing) return noStoreJson({ error: "Not found" }, { status: 404 });

  const ticket = await Ticket.findByIdAndUpdate(
    id,
    { status },
    { new: true, runValidators: true }
  );
  if (!ticket) return noStoreJson({ error: "Not found" }, { status: 404 });

  await recordAuditEvent({
    eventType: AUDIT_EVENT_TYPES.TICKET_STATUS_CHANGED,
    userId: session.id,
    userRole: session.role,
    resourceId: ticket._id.toString(),
    outcome: "success",
    details: {
      previousStatus: existing.status,
      newStatus: ticket.status,
    },
    request,
  });

  return noStoreJson(ticket);
}

export async function DELETE(request, { params }) {
  const guardError = await protectMutationRequest(request, {
    requireCsrf: true,
    requireJson: false,
  });
  if (guardError) return guardError;

  const { session, errorResponse: authError } = await requireAuth(request);
  if (authError) return authError;

  const roleError = requireRole(session, ["admin"], request);
  if (roleError) return roleError;

  const { id } = await params;
  const idError = validateTicketId(id);
  if (idError) return idError;

  await connectDB();
  const ticket = await Ticket.findByIdAndDelete(id);
  if (!ticket) return noStoreJson({ error: "Not found" }, { status: 404 });

  await recordAuditEvent({
    eventType: AUDIT_EVENT_TYPES.TICKET_DELETED,
    userId: session.id,
    userRole: session.role,
    resourceId: ticket._id.toString(),
    outcome: "success",
    details: {
      previousStatus: ticket.status,
      priority: ticket.priority,
      category: ticket.category,
    },
    request,
  });

  return noStoreJson({ message: "Deleted" });
}
