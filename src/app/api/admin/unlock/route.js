import {
  noStoreJson, parseJsonBody, protectMutationRequest, requireAuth, requireRole,
} from "@/lib/requestProtection";
import { getClientIp, normaliseEmail, unlockAccount } from "@/lib/bruteForce";
import { recordSecurityEvent } from "@/lib/bfEvents";

export async function POST(request) {
  const guardError = await protectMutationRequest(request, { requireCsrf: true, requireJson: true });
  if (guardError) return guardError;
  const { session, errorResponse } = await requireAuth(request);
  if (errorResponse) return errorResponse;
  const roleError = requireRole(session, ["admin"], request);
  if (roleError) return roleError;
  const { body, errorResponse: bodyError } = await parseJsonBody(request);
  if (bodyError) return bodyError;

  const email = normaliseEmail(body.email);
  if (!email) return noStoreJson({ error: "A valid email is required" }, { status: 400 });

  const removed = await unlockAccount(email);
  recordSecurityEvent({
    type: "account_unlocked", userId: session.id, email,
    ip: getClientIp(request),
    outcome: removed ? "unlocked" : "no_lock", detail: "by administrator",
  });
  return noStoreJson({ message: removed ? "Account unlocked" : "No active lock found for that email" });
}