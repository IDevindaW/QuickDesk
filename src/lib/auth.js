import { SignJWT, jwtVerify } from "jose";
import { cookies } from "next/headers";

export const SESSION_COOKIE_NAME = "token";
const ALLOWED_ROLES = new Set(["user", "admin"]);

function getJwtSecret() {
  const raw = process.env.JWT_SECRET;
  if (!raw || raw.trim().length < 16) {
    throw new Error("JWT_SECRET must be defined and at least 16 characters long");
  }
  return new TextEncoder().encode(raw);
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

export async function createToken(payload) {
  return new SignJWT(payload)
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime("2h")
    .sign(getJwtSecret());
}

export async function verifyToken(token) {
  if (!token || typeof token !== "string") return null;
  try {
    const { payload } = await jwtVerify(token, getJwtSecret(), {
      algorithms: ["HS256"],
    });
    if (
      typeof payload?.id !== "string" ||
      typeof payload?.name !== "string" ||
      !ALLOWED_ROLES.has(payload?.role)
    ) {
      return null;
    }
    return payload; // { id, name, role }
  } catch {
    return null;
  }
}

export async function getSession() {
  const store = await cookies();
  const token = store.get(SESSION_COOKIE_NAME)?.value;
  return verifyToken(token);
}

export async function setSessionCookie(token) {
  const store = await cookies();
  store.set(SESSION_COOKIE_NAME, token, getSessionCookieOptions(60 * 60 * 2));
}

export async function clearSessionCookie() {
  const store = await cookies();
  store.set(SESSION_COOKIE_NAME, "", getSessionCookieOptions(0));
}
