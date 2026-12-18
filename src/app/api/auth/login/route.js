import bcrypt from "bcryptjs";
import { connectDB } from "@/lib/db";
import User from "@/models/User";
import { createToken, setSessionCookie } from "@/lib/auth";
import {
  noStoreJson,
  parseJsonBody,
  protectMutationRequest,
  rotateCsrfCookie,
} from "@/lib/requestProtection";

export async function POST(request) {
  const guardError = await protectMutationRequest(request, {
    requireCsrf: false,
    requireJson: true,
  });
  if (guardError) return guardError;

  const { body, errorResponse } = await parseJsonBody(request);
  if (errorResponse) return errorResponse;

  const { email, password } = body;
  if (typeof email !== "string" || typeof password !== "string" || !email || !password) {
    return noStoreJson({ error: "Email and password are required" }, { status: 400 });
  }

  await connectDB();

  const user = await User.findOne({ email: email.trim().toLowerCase() });
  if (!user || !(await bcrypt.compare(password, user.password))) {
    return noStoreJson({ error: "Invalid credentials" }, { status: 401 });
  }

  const token = await createToken({
    id: user._id.toString(),
    name: user.name,
    role: user.role,
  });
  await setSessionCookie(token);
  await rotateCsrfCookie();
  return noStoreJson({ message: "Logged in", role: user.role });
}
