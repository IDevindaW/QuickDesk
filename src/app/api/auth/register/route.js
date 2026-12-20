import bcrypt from "bcryptjs";
import { connectDB } from "@/lib/db";
import User from "@/models/User";
import { validatePassword } from "@/lib/passwordPolicy";
import { hasAllowedOrigin, authResponse } from "@/lib/auth";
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

    // R2: rate limit registration with the same per-IP limit as login (BF-02)
    const limit = await checkRateLimit(request);
    if (limit.blocked) return blockedResponse(limit.retryAfter);

    const body = await request.json().catch(() => null);

    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return Response.json(
        { error: "Invalid registration details." },
        { status: 400 }
      );
    }

    const { name, email, password } = body;

    if (
      typeof name !== "string" ||
      typeof email !== "string" ||
      typeof password !== "string"
    ) {
      return Response.json(
        { error: "All fields are required." },
        { status: 400 }
      );
    }

    const cleanName = name.trim();
    const cleanEmail = email.trim().toLowerCase();

    if (
      !cleanName ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)
    ) {
      return Response.json(
        { error: "Invalid registration details." },
        { status: 400 }
      );
    }

    const passwordError = validatePassword(
      password,
      cleanName,
      cleanEmail
    );

    if (passwordError) {
      return Response.json(
        { error: passwordError },
        { status: 400 }
      );
    }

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