import { SignJWT, jwtVerify } from "jose";
import { cookies } from "next/headers";
import { randomUUID } from "node:crypto";
import mongoose from "mongoose";
import { connectDB } from "@/lib/db";
import User from "@/models/User";

export const SESSION_COOKIE_NAME = "token";
const ENROLLMENT_COOKIE = "mfa_enrollment";

function getSecret() {
  const value = process.env.JWT_SECRET;
  if (!value || new TextEncoder().encode(value).length < 32) {
    throw new Error("JWT secret is missing or too short.");
  }
  return new TextEncoder().encode(value);
}
async function sign(payload, expiresIn) {
  return new SignJWT(payload)
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setJti(randomUUID())
    .setExpirationTime(expiresIn)
    .sign(getSecret());
}
export async function createToken({ id, name, role, mfaVerified }) {
  return sign({ id, name, role, purpose: "session", mfaVerified: mfaVerified === true }, "2h");
}
export async function createEnrollmentToken(id, enrollmentId) {
  return sign({ id, enrollmentId, purpose: "admin-mfa-enrollment" }, "10m");
}

// Checks signature, expiry and claims only (no database). proxy.js uses this.
export async function verifyToken(token, purpose = "session") {
  if (!token || typeof token !== "string") return null;
  try {
    const { payload } = await jwtVerify(token, getSecret(), {
      algorithms: ["HS256"],
      requiredClaims: ["exp", "iat", "jti"],
    });
    if (
      payload.purpose !== purpose ||
      typeof payload.id !== "string" ||
      !/^[a-f0-9]{24}$/i.test(payload.id) ||
      typeof payload.jti !== "string"
    ) return null;
    return payload;
  } catch {
    return null;
  }
}
async function readToken(cookieName, purpose) {
  const store = await cookies();
  return verifyToken(store.get(cookieName)?.value, purpose);
}

// Only fully authenticated sessions can use the ticket APIs.
export async function getSession() {
  const payload = await readToken(SESSION_COOKIE_NAME, "session");
  if (!payload) return null;
  await connectDB();
  const user = await User.findById(payload.id).select("name role mfaEnabled").lean();
  if (
    !user ||
    !["user", "admin"].includes(user.role) ||
    payload.role !== user.role ||
    (user.role === "admin" && user.mfaEnabled !== true) ||
    payload.mfaVerified !== (user.mfaEnabled === true)
  ) return null;
  return { ...payload, name: user.name, role: user.role };
}
// Only for MFA setup and confirmation, never for ticket APIs.
export async function getMFASetupSession() {
  const normal = await getSession();
  if (normal) return normal;
  const payload = await readToken(ENROLLMENT_COOKIE, "admin-mfa-enrollment");
  if (!payload || typeof payload.enrollmentId !== "string") return null;
  await connectDB();
  const user = await User.findOne({
    _id: payload.id,
    role: "admin",
    mfaEnabled: mongoose.trusted({ $ne: true }),
    adminEnrollmentId: payload.enrollmentId,
    adminEnrollmentExpiresAt: mongoose.trusted({ $gt: new Date() }),
  }).select("_id").lean();
  return user ? payload : null;
}

export function getSessionCookieOptions(maxAge = 60 * 60 * 2) {
  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge,
  };
}
export async function setSessionCookie(token) {
  const store = await cookies();
  store.delete(ENROLLMENT_COOKIE);
  store.set(SESSION_COOKIE_NAME, token, getSessionCookieOptions());
}
export async function setEnrollmentCookie(token) {
  const store = await cookies();
  store.delete(SESSION_COOKIE_NAME);
  store.set(ENROLLMENT_COOKIE, token, getSessionCookieOptions(600));
}
export async function clearSessionCookie() {
  const store = await cookies();
  store.delete(SESSION_COOKIE_NAME);
  store.delete(ENROLLMENT_COOKIE);
}
export function hasAllowedOrigin(request) {
  const origin = request.headers.get("origin");
  return Boolean(origin && process.env.APP_ORIGIN && origin === process.env.APP_ORIGIN);
}
export function authResponse(body, status = 200) {
  return Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
}