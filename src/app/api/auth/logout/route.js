import { clearSessionCookie, getSession } from "@/lib/auth";
import { AUDIT_EVENT_TYPES, recordAuditEvent } from "@/lib/auditLog";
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

    const session = await getSession().catch(() => null);

    await clearSessionCookie();
    await clearCsrfCookie();

    await recordAuditEvent({
      eventType: AUDIT_EVENT_TYPES.AUTH_LOGOUT,
      userId: session?.id ?? null,
      userRole: session?.role ?? null,
      outcome: "success",
      details: { hadActiveSession: Boolean(session) },
      request,
    });

    return noStoreJson({ message: "Logged out" });
  } catch (error) {
    return safeErrorResponse(error);
  }
}
