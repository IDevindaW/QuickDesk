import bcrypt from "bcryptjs";
import { connectDB } from "@/lib/db";
import User from "@/models/User";
import { hasAllowedOrigin, authResponse } from "@/lib/auth";
import { parseJsonBody, requireJsonContentType } from "@/lib/requestProtection";
import { validateRegisterInput } from "@/lib/validation";
import { AUDIT_EVENT_TYPES, recordAuditEvent } from "@/lib/auditLog";
// R2: rate limiting helpers
import { checkRateLimit, blockedResponse } from "@/lib/bruteForce";

const registrationMessage =
  "Registration request processed. You may proceed to login.";

export async function POST(request) {
  try {
    if (!hasAllowedOrigin(request)) {
      return authResponse({ error: "Request not allowed." }, 403);
    }

    const contentTypeError = requireJsonContentType(request);
    if (contentTypeError) return contentTypeError;

    // R2: rate limit registration with the same per-IP limit as login (BF-02)
    const limit = await checkRateLimit(request);
    if (limit.blocked) return blockedResponse(limit.retryAfter);

    const { body, errorResponse: bodyError } = await parseJsonBody(request);
    if (bodyError) return bodyError;

    const validation = validateRegisterInput(body);
    if (!validation.ok) {
      return Response.json(
        { error: validation.error },
        { status: validation.status }
      );
    }

    const {
      name: cleanName,
      email: cleanEmail,
      password,
    } = validation.data;

    await connectDB();

    const hashed = await bcrypt.hash(password, 12);

    try {
      const createdUser = await User.create({
        name: cleanName,
        email: cleanEmail,
        password: hashed,
        role: "user",
      });
      await recordAuditEvent({
        eventType: AUDIT_EVENT_TYPES.AUTH_REGISTER,
        userId: createdUser._id.toString(),
        userRole: createdUser.role,
        outcome: "success",
        details: { method: "self_registration" },
        request,
      });
    } catch (error) {
      if (error.code !== 11000) {
        throw error;
      }
      await recordAuditEvent({
        eventType: AUDIT_EVENT_TYPES.AUTH_REGISTER,
        userId: null,
        userRole: null,
        outcome: "failure",
        details: { reason: "duplicate_email" },
        request,
      });
    }

    return Response.json(
      { message: registrationMessage },
      { status: 200 }
    );
  } catch {
    return Response.json(
      { error: "Unable to process registration." },
      { status: 500 }
    );
  }
}