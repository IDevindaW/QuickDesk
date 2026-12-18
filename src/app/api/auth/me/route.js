import {
  ensureCsrfCookie,
  noStoreJson,
  requireAuth,
} from "@/lib/requestProtection";

export async function GET() {
  const { session, errorResponse } = await requireAuth();
  if (errorResponse) return errorResponse;

  await ensureCsrfCookie();
  return noStoreJson({ id: session.id, name: session.name, role: session.role });
}
