import { clearSessionCookie } from "@/lib/auth";
import {
  clearCsrfCookie,
  noStoreJson,
  protectMutationRequest,
  safeErrorResponse,
} from "@/lib/requestProtection";

export async function POST(request) {
  try {
    const guardError = await protectMutationRequest(request, {
      requireCsrf: true,
      requireJson: false,
    });
    if (guardError) return guardError;

    await clearSessionCookie();
    await clearCsrfCookie();
    return noStoreJson({ message: "Logged out" });
  } catch (error) {
    return safeErrorResponse(error);
  }
}
