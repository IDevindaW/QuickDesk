import bcrypt from "bcryptjs";
import { connectDB } from "@/lib/db";
import User from "@/models/User";
import {
  createToken, setSessionCookie, clearSessionCookie,
  createEnrollmentToken, setEnrollmentCookie,
  hasAllowedOrigin, authResponse,
} from "@/lib/auth";
import { decryptSecret, verifyMFACode } from "@/lib/mfa";
import { reserveMFAAttempt } from "@/lib/mfaAttempts";
import { rotateCsrfCookie } from "@/lib/requestProtection";
import { AUDIT_EVENT_TYPES, recordAuditEvent } from "@/lib/auditLog";
// R2: brute-force protection helpers
import {
  getClientIp, checkRateLimit, checkLock, recordFailure, resetFailures, blockedResponse,
} from "@/lib/bruteForce";

export const runtime = "nodejs";

const INVALID_CREDENTIALS = "Invalid email or password.";
const INVALID_MFA = "Invalid, expired or already used authentication code.";

const dummyHash = bcrypt.hashSync(
  "QuickDesk-Dummy-Password-Not-An-Account", 12
);

export async function POST(request) {
  try {
    if (!hasAllowedOrigin(request)) {
      return authResponse({ error: "Request not allowed." }, 403);
    }

    // R2: rate limit by client IP before doing any other work (BF-02)
    const ip = getClientIp(request);
    const limit = await checkRateLimit(request);
    if (limit.blocked) return blockedResponse(limit.retryAfter);

    // A new login must not inherit an older authenticated browser session.
    await clearSessionCookie();

    const body = await request.json().catch(() => null);
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return authResponse({ error: "Invalid login details." }, 400);
    }

    const { email, password, mfaCode, recoveryCode, adminEnrollmentCode } = body;
    if (typeof email !== "string" || typeof password !== "string") {
      return authResponse({ error: "Email and password are required." }, 400);
    }

    const cleanEmail = email.trim().toLowerCase();
    if (
      !cleanEmail ||
      cleanEmail.length > 254 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail) ||
      !password ||
      Buffer.byteLength(password, "utf8") > 72
    ) {
      return authResponse({ error: "Invalid login details." }, 400);
    }

    // R2: refuse locked emails before checking the password (BF-01, BF-04, BF-06)
    const lock = await checkLock(cleanEmail);
    if (lock.locked) {
      await recordAuditEvent({
        eventType: AUDIT_EVENT_TYPES.AUTH_LOGIN_FAILURE,
        userId: null,
        userRole: null,
        outcome: "failure",
        details: { reason: "account_locked" },
        request,
      });
      return blockedResponse(lock.retryAfter);
    }

    // R2: every failed sign-in step counts toward the lockout (BF-01)
    const fail = async (message, reason = "invalid_credentials", targetUser = null) => {
      await recordFailure(cleanEmail, ip);
      await recordAuditEvent({
        eventType: AUDIT_EVENT_TYPES.AUTH_LOGIN_FAILURE,
        userId: targetUser?._id?.toString() ?? null,
        userRole: targetUser?.role ?? null,
        outcome: "failure",
        details: { reason },
        request,
      });
      return authResponse({ error: message }, 401);
    };

    await connectDB();
    const user = await User.findOne({ email: cleanEmail }).select(
      "+mfaSecret +recoveryCodeHashes +mfaLastUsedStep " +
      "+adminEnrollmentId +adminEnrollmentHash +adminEnrollmentExpiresAt"
    );

    const passwordMatches = await bcrypt.compare(
      password, user ? user.password : dummyHash
    );
    if (!user || !passwordMatches) {
      return fail(INVALID_CREDENTIALS, "invalid_credentials", user || null); // R2
    }

    // Admins cannot receive a normal session until MFA is enabled.
    if (user.role === "admin" && !user.mfaEnabled) {
      if (
        !user.adminEnrollmentId || !user.adminEnrollmentHash ||
        !user.adminEnrollmentExpiresAt ||
        user.adminEnrollmentExpiresAt <= new Date()
      ) {
        return authResponse({
          error: "Administrator MFA setup is required. Ask your project owner for a new enrollment code.",
        }, 403);
      }

      if (adminEnrollmentCode === undefined) {
        return authResponse({
          mfaSetupRequired: true,
          message: "Enter the administrator enrollment code.",
        });
      }

      if (!(await reserveMFAAttempt(user._id))) {
        return authResponse({ error: "Too many attempts. Wait five minutes." }, 429);
      }

      if (
        typeof adminEnrollmentCode !== "string" ||
        !/^[a-f0-9]{32}$/i.test(adminEnrollmentCode) ||
        !(await bcrypt.compare(adminEnrollmentCode.toLowerCase(), user.adminEnrollmentHash))
      ) {
        return fail("Invalid enrollment code.", "invalid_enrollment_code", user); // R2
      }

      const token = await createEnrollmentToken(
        user._id.toString(), user.adminEnrollmentId
      );

      // Atomically consume the enrollment code. The limited token expires
      // after ten minutes and is also checked against the database grant.
      const claimed = await User.updateOne({
        _id: user._id,
        role: "admin",
        password: user.password,
        mfaEnabled: { $ne: true },
        adminEnrollmentId: user.adminEnrollmentId,
        adminEnrollmentHash: user.adminEnrollmentHash,
        adminEnrollmentExpiresAt: { $gt: new Date() },
      }, { $set: { adminEnrollmentHash: null } });

      if (claimed.modifiedCount !== 1) {
        return authResponse({ error: "Enrollment code is no longer valid." }, 409);
      }

      await setEnrollmentCookie(token);
      return authResponse({ enrollmentAuthorized: true });
    }

    if (user.mfaEnabled) {
      if (mfaCode === undefined && recoveryCode === undefined) {
        return authResponse({ mfaRequired: true, message: "Enter your authentication code." });
      }

      if (mfaCode !== undefined && recoveryCode !== undefined) {
        return authResponse({ error: "Provide only one authentication code." }, 400);
      }

      if (!(await reserveMFAAttempt(user._id))) {
        return authResponse({ error: "Too many attempts. Wait five minutes." }, 429);
      }

      const filter = {
        _id: user._id,
        role: user.role,
        password: user.password,
        mfaEnabled: true,
        mfaSecret: user.mfaSecret,
      };

      if (recoveryCode !== undefined) {
        if (typeof recoveryCode !== "string" || !/^[a-f0-9]{32}$/i.test(recoveryCode)) {
          return fail(INVALID_MFA, "invalid_recovery_code_format", user); // R2
        }

        let matchedHash = null;
        for (const hash of user.recoveryCodeHashes || []) {
          if (await bcrypt.compare(recoveryCode.toLowerCase(), hash)) {
            matchedHash = hash;
            break;
          }
        }

        if (!matchedHash) return fail(INVALID_MFA, "invalid_recovery_code", user); // R2

        const result = await User.updateOne(
          { ...filter, recoveryCodeHashes: matchedHash },
          { $pull: { recoveryCodeHashes: matchedHash } }
        );
        if (result.modifiedCount !== 1) return fail(INVALID_MFA, "recovery_code_already_used", user); // R2
      } else {
        const secret = decryptSecret(user.mfaSecret);
        const step = verifyMFACode(secret, user.email, mfaCode);
        if (step === null) return fail(INVALID_MFA, "invalid_mfa_code", user); // R2

        // Only the current time step is valid, and each accepted step
        // can be used only once, including during parallel requests.
        const result = await User.updateOne(
          {
            ...filter,
            $or: [
              { mfaLastUsedStep: null },
              { mfaLastUsedStep: { $lt: step } },
            ],
          },
          { $set: { mfaLastUsedStep: step } }
        );

        if (result.modifiedCount !== 1) return fail(INVALID_MFA, "mfa_code_replayed", user); // R2
      }
    }

    // Only issue a session after all required factors have been verified.
    if (bcrypt.getRounds(user.password) < 12) {
      const upgradedHash = await bcrypt.hash(password, 12);
      await User.updateOne(
        { _id: user._id, password: user.password },
        { $set: { password: upgradedHash } }
      );
    }

    // R2: full success (password and any required second factor): clear the counter (BF-05)
    await resetFailures(cleanEmail);

    const token = await createToken({
      id: user._id.toString(),
      name: user.name,
      role: user.role,
      mfaVerified: user.mfaEnabled === true,
    });

    await setSessionCookie(token);
    await rotateCsrfCookie();
    await recordAuditEvent({
      eventType: AUDIT_EVENT_TYPES.AUTH_LOGIN_SUCCESS,
      userId: user._id.toString(),
      userRole: user.role,
      outcome: "success",
      details: { secondFactorVerified: user.mfaEnabled === true },
      request,
    });
    return authResponse({ authenticated: true, message: "Logged in", role: user.role });
  } catch {
    return authResponse({ error: "Unable to process login." }, 500);
  }
}