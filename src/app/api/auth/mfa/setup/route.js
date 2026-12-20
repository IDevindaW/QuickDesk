import bcrypt from "bcryptjs";
import { connectDB } from "@/lib/db";
import { getMFASetupSession, hasAllowedOrigin, authResponse } from "@/lib/auth";
import User from "@/models/User";
import { generateMFASecret, generateMFAQRCode, encryptSecret } from "@/lib/mfa";

export const runtime = "nodejs";

export async function POST(request) {
  try {
    if (!hasAllowedOrigin(request)) {
      return authResponse({ error: "Request not allowed." }, 403);
    }

    const session = await getMFASetupSession();
    if (!session) {
      return authResponse({ error: "Login or restart administrator enrollment." }, 401);
    }

    const body = await request.json().catch(() => null);
    if (
      typeof body?.password !== "string" ||
      !body.password ||
      Buffer.byteLength(body.password, "utf8") > 72
    ) {
      return authResponse({ error: "Invalid credentials." }, 400);
    }

    await connectDB();
    const user = await User.findById(session.id);
    if (!user || !(await bcrypt.compare(body.password, user.password))) {
      return authResponse({ error: "Invalid credentials." }, 401);
    }
    if (user.mfaEnabled) {
      return authResponse({ error: "MFA is already enabled." }, 409);
    }

    const filter = {
      _id: user._id,
      password: user.password,
      mfaEnabled: { $ne: true },
    };
    if (session.purpose === "admin-mfa-enrollment") {
      Object.assign(filter, {
        role: "admin",
        adminEnrollmentId: session.enrollmentId,
        adminEnrollmentExpiresAt: { $gt: new Date() },
      });
    } else {
      filter.role = "user";
    }

    const secret = generateMFASecret();
    const qrCode = await generateMFAQRCode(secret, user.email);
    const result = await User.updateOne(filter, {
      $set: {
        mfaPendingSecret: encryptSecret(secret),
        mfaPendingSessionId: session.jti,
        mfaPendingExpiresAt: new Date(
          Math.min(Date.now() + 600000, session.exp * 1000)
        ),
      },
    });

    if (result.matchedCount !== 1) {
      return authResponse({ error: "Unable to start MFA setup." }, 409);
    }

    return authResponse({ qrCode, message: "Scan the QR code using your authenticator." });
  } catch {
    return authResponse({ error: "Unable to initialize MFA setup." }, 500);
  }
}
