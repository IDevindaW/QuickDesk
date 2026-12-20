import {
  ensureCsrfCookie,
  noStoreJson,
  requireAuth,
  safeErrorResponse,
} from "@/lib/requestProtection";

export async function GET(request) {
  try {
    const { session, errorResponse } = await requireAuth(request);
    if (errorResponse) return errorResponse;
    await ensureCsrfCookie();
    return noStoreJson({
      id: session.id,
      name: session.name,
      role: session.role,
      mfaEnabled: session.mfaVerified === true,
    });
  } catch (error) {
    return safeErrorResponse(error);
  }
}