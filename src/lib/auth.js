
import { SignJWT, jwtVerify } from "jose";
import { cookies } from "next/headers";

function getSecret() {
  const value = process.env.JWT_SECRET;

  if (!value || new TextEncoder().encode(value).length < 32) {
    throw new Error("JWT secret is missing or too short.");
  }

  return new TextEncoder().encode(value);
}

export async function createToken(payload) {
  return new SignJWT(payload)
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime("2h")
    .sign(getSecret());
}

export async function getSession() {
  const store = await cookies();
  const token = store.get("token")?.value;

  if (!token) return null;

  try {
    const { payload } = await jwtVerify(
      token,
      getSecret(),
      {
        algorithms: ["HS256"],
        requiredClaims: ["exp"],
      }
    );

    if (
      typeof payload.id !== "string" ||
      typeof payload.name !== "string" ||
      !["user", "admin"].includes(payload.role)
    ) {
      return null;
    }

    return payload;
  } catch {
    return null;
  }
}

export async function setSessionCookie(token) {
  const store = await cookies();

  store.set("token", token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: 60 * 60 * 2,
  });
}

export async function clearSessionCookie() {
  const store = await cookies();
  store.delete("token");
}
