import mongoose from "mongoose";
import { connectDB } from "@/lib/db";
import {
  getMFASetupSession, hasAllowedOrigin, authResponse, clearSessionCookie,
} from "@/lib/auth";
import User from "@/models/User";
import {
  decryptSecret, verifyMFACode, generateRecoveryCodes,
  hashRecoveryCodes,
} from "@/lib/mfa";
import { reserveMFAAttempt } from "@/lib/mfaAttempts";
import { parseJsonBody, requireJsonContentType } from "@/lib/requestProtection";
import { validateMfaConfirmInput } from "@/lib/validation";

export const runtime = "nodejs";

export async function POST(request) {
  try {
    if (!hasAllowedOrigin(request)) {
      return authResponse({ error: "Request not allowed." }, 403);
    }

    const contentTypeError = requireJsonContentType(request);
    if (contentTypeError) return contentTypeError;

    const session = await getMFASetupSession();
    if (!session) {
      return authResponse({ error: "Login or restart administrator enrollment." }, 401);
    }

    const { body, errorResponse: bodyError } = await parseJsonBody(request);
    if (bodyError) return bodyError;

    const validation = validateMfaConfirmInput(body);
    if (!validation.ok) {
      return authResponse({ error: validation.error }, validation.status);
    }
    const { code } = validation.data;

    await connectDB();
    const user = await User.findById(session.id)
      .select("+mfaPendingSecret +mfaPendingExpiresAt +mfaPendingSessionId");

    if (!user) return authResponse({ error: "Unauthorized." }, 401);
    if (user.mfaEnabled) {
      return authResponse({ error: "MFA is already enabled." }, 409);
    }
    if (
      !user.mfaPendingSecret ||
      user.mfaPendingSessionId !== session.jti ||
      !user.mfaPendingExpiresAt ||
      user.mfaPendingExpiresAt <= new Date()
    ) {
      return authResponse({ error: "MFA setup has expired. Start again." }, 400);
    }

    if (!(await reserveMFAAttempt(user._id))) {
      return authResponse({ error: "Too many attempts. Wait five minutes." }, 429);
    }

    const secret = decryptSecret(user.mfaPendingSecret);
    const matchedStep = verifyMFACode(secret, user.email, code);
    if (matchedStep === null) {
      return authResponse({ error: "Invalid or expired verification code." }, 400);
    }

    const recoveryCodes = generateRecoveryCodes();
    const recoveryCodeHashes = await hashRecoveryCodes(recoveryCodes);

    const filter = {
      _id: user._id,
      mfaEnabled: mongoose.trusted({ $ne: true }),
      mfaPendingSecret: user.mfaPendingSecret,
      mfaPendingSessionId: session.jti,
      mfaPendingExpiresAt: mongoose.trusted({ $gt: new Date() }),
    };
    if (session.purpose === "admin-mfa-enrollment") {
      Object.assign(filter, {
        role: "admin",
        adminEnrollmentId: session.enrollmentId,
        adminEnrollmentExpiresAt: mongoose.trusted({ $gt: new Date() }),
      });
    } else {
      filter.role = "user";
    }

    const result = await User.updateOne(filter, {
      $set: {
        mfaEnabled: true,
        mfaSecret: user.mfaPendingSecret,
        mfaEnabledAt: new Date(),
        recoveryCodeHashes,
        mfaLastUsedStep: matchedStep,
        mfaPendingSecret: null,
        mfaPendingExpiresAt: null,
        mfaPendingSessionId: null,
        adminEnrollmentId: null,
        adminEnrollmentHash: null,
        adminEnrollmentExpiresAt: null,
      },
    });
    if (result.modifiedCount !== 1) {
      return authResponse({ error: "MFA setup changed. Start again." }, 409);
    }

    // Force fresh login using the newly enabled second factor.
    await clearSessionCookie();
    return authResponse({ message: "MFA enabled successfully.", recoveryCodes });
  } catch {
    return authResponse({ error: "Unable to confirm MFA setup." }, 500);
  }
}
