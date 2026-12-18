import bcrypt from "bcryptjs";
import { connectDB } from "@/lib/db";
import User from "@/models/User";
import {
  noStoreJson,
  parseJsonBody,
  protectMutationRequest,
} from "@/lib/requestProtection";

export async function POST(request) {
  const guardError = await protectMutationRequest(request, {
    requireCsrf: false,
    requireJson: true,
  });
  if (guardError) return guardError;

  const { body, errorResponse } = await parseJsonBody(request);
  if (errorResponse) return errorResponse;

  const { name, email, password } = body;
  if (
    typeof name !== "string" ||
    typeof email !== "string" ||
    typeof password !== "string" ||
    !name.trim() ||
    !email.trim() ||
    !password
  ) {
    return noStoreJson({ error: "All fields are required" }, { status: 400 });
  }

  const normalizedEmail = email.trim().toLowerCase();
  await connectDB();
  const existing = await User.findOne({ email: normalizedEmail });
  if (existing) {
    return noStoreJson({ error: "Email already registered" }, { status: 409 });
  }

  const hashed = await bcrypt.hash(password, 10);
  await User.create({ name: name.trim(), email: normalizedEmail, password: hashed });
  return noStoreJson({ message: "Registered successfully" }, { status: 201 });
}
