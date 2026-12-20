import { connectDB } from "@/lib/db";
import Ticket from "@/models/Ticket";
import {
  noStoreJson,
  parseJsonBody,
  protectMutationRequest,
  requireAuth,
  safeErrorResponse,
} from "@/lib/requestProtection";
import {
  validateCreateTicketInput,
  validateTicketQuery,
} from "@/lib/validation";

export async function GET(request) {
  try {
    const { session, errorResponse } = await requireAuth(request);
    if (errorResponse) return errorResponse;

    const queryValidation = validateTicketQuery(request.nextUrl?.searchParams);
    if (!queryValidation.ok) {
      return noStoreJson({ error: queryValidation.error }, { status: queryValidation.status });
    }

    await connectDB();
    const filter = session.role === "admin" ? {} : { createdBy: session.id };
    const tickets = await Ticket.find(filter).sort({ createdAt: -1 });
    return noStoreJson(tickets);
  } catch (error) {
    return safeErrorResponse(error);
  }
}

export async function POST(request) {
  try {
    const guardError = await protectMutationRequest(request, {
      requireCsrf: true,
      requireJson: true,
    });
    if (guardError) return guardError;

    const { session, errorResponse: authError } = await requireAuth(request);
    if (authError) return authError;

    const { body, errorResponse: bodyError } = await parseJsonBody(request);
    if (bodyError) return bodyError;

    const validation = validateCreateTicketInput(body);
    if (!validation.ok) {
      return noStoreJson({ error: validation.error }, { status: validation.status });
    }

    const { title, description, priority, category } = validation.data;

    await connectDB();
    const ticket = await Ticket.create({
      title,
      description,
      priority,
      category,
      createdBy: session.id,
      createdByName: session.name,
    });
    return noStoreJson(ticket, { status: 201 });
  } catch (error) {
    return safeErrorResponse(error);
  }
}
