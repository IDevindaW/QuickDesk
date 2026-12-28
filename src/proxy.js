import { NextResponse } from "next/server";
import { SESSION_COOKIE_NAME, getSessionCookieOptions, verifyToken } from "@/lib/auth";
import { logAccessDenied, verifySameOrigin } from "@/lib/requestProtection";

function withNoStore(response) {
  response.headers.set("Cache-Control", "no-store, no-cache, must-revalidate, private");
  response.headers.set("Pragma", "no-cache");
  return response;
}

export async function proxy(request) {
  const { pathname } = request.nextUrl;

  if (pathname.startsWith("/api/")) {
    const originError = verifySameOrigin(request);
    if (originError) return originError;

    if (request.method === "OPTIONS") {
      return new NextResponse(null, { status: 204 });
    }
  }

  const isProtectedApi = pathname.startsWith("/api/tickets") || pathname.startsWith("/api/admin");
  const isProtectedPage = pathname.startsWith("/dashboard") || pathname.startsWith("/admin");

  if (!isProtectedApi && !isProtectedPage) {
    return NextResponse.next();
  }

  const rawToken = request.cookies.get(SESSION_COOKIE_NAME)?.value;
  const session = await verifyToken(rawToken);

  if (!session) {
    logAccessDenied(request, {
      status: isProtectedApi ? 401 : 307,
      reason: rawToken ? "invalid_or_expired_session" : "missing_session",
    });

    if (isProtectedApi) {
      return withNoStore(
        NextResponse.json({ error: "Unauthorized" }, { status: 401 })
      );
    }

    const loginUrl = new URL("/login", request.url);
    const response = withNoStore(NextResponse.redirect(loginUrl));
    if (rawToken) {
      response.cookies.set(SESSION_COOKIE_NAME, "", getSessionCookieOptions(0));
    }
    return response;
  }

  return withNoStore(NextResponse.next());
}

export const config = {
  matcher: ["/dashboard/:path*", "/api/:path*"],
};
