import { connectDB } from "@/lib/db";
import Ticket from "@/models/Ticket";
import { AUDIT_EVENT_TYPES, recordAuditEvent } from "@/lib/auditLog";
import {
  noStoreJson,
  parseJsonBody,
  protectMutationRequest,
  requireAuth,
} from "@/lib/requestProtection";

const ALLOWED_PRIORITIES = new Set(["low", "medium", "high"]);
const ALLOWED_CATEGORIES = new Set(["hardware", "software", "network", "account", "other"]);

export async function GET(request) {
  const { session, errorResponse } = await requireAuth(request);
  if (errorResponse) return errorResponse;

  await connectDB();
  const filter = session.role === "admin" ? {} : { createdBy: session.id };
  const tickets = await Ticket.find(filter).sort({ createdAt: -1 });
  return noStoreJson(tickets);
}

export async function POST(request) {
  const guardError = await protectMutationRequest(request, {
    requireCsrf: true,
    requireJson: true,
  });
  if (guardError) return guardError;

  const { session, errorResponse: authError } = await requireAuth(request);
  if (authError) return authError;

  const { body, errorResponse: bodyError } = await parseJsonBody(request);
  if (bodyError) return bodyError;

  const { title, description, priority, category } = body;
  if (
    typeof title !== "string" ||
    typeof description !== "string" ||
    !title.trim() ||
    !description.trim()
  ) {
    return noStoreJson({ error: "Title and description required" }, { status: 400 });
  }

  const safePriority = priority === undefined ? "medium" : priority;
  const safeCategory = category === undefined ? "other" : category;
  if (!ALLOWED_PRIORITIES.has(safePriority) || !ALLOWED_CATEGORIES.has(safeCategory)) {
    return noStoreJson({ error: "Invalid priority or category" }, { status: 400 });
  }

  await connectDB();
  const ticket = await Ticket.create({
    title: title.trim(),
    description: description.trim(),
    priority: safePriority,
    category: safeCategory,
    createdBy: session.id,
    createdByName: session.name,
  });

  await recordAuditEvent({
    eventType: AUDIT_EVENT_TYPES.TICKET_CREATED,
    userId: session.id,
    userRole: session.role,
    resourceId: ticket._id.toString(),
    outcome: "success",
    details: {
      priority: ticket.priority,
      category: ticket.category,
      status: ticket.status,
    },
    request,
  });

  return noStoreJson(ticket, { status: 201 });
}
