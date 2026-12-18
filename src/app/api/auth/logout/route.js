import { clearSessionCookie } from "@/lib/auth";
import {
  clearCsrfCookie,
  noStoreJson,
  protectMutationRequest,
} from "@/lib/requestProtection";

export async function POST(request) {
  const guardError = await protectMutationRequest(request, {
    requireCsrf: true,
    requireJson: false,
  });
  if (guardError) return guardError;

  await clearSessionCookie();
  await clearCsrfCookie();
  return noStoreJson({ message: "Logged out" });
}
