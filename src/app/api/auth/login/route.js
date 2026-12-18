
import bcrypt from "bcryptjs";
import { connectDB } from "@/lib/db";
import User from "@/models/User";
import { createToken, setSessionCookie } from "@/lib/auth";

const INVALID_CREDENTIALS = "Invalid email or password.";

// Dummy hash for comparable verification work
// when an account does not exist.
const dummyHash = bcrypt.hashSync(
  "QuickDesk-Dummy-Password-Not-An-Account",
  12
);

export async function POST(request) {
  try {
    const body = await request.json().catch(() => null);

    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return Response.json(
        { error: "Invalid login details." },
        { status: 400 }
      );
    }

    const { email, password } = body;

    // Server-side input validation
    if (
      typeof email !== "string" ||
      typeof password !== "string"
    ) {
      return Response.json(
        { error: "Email and password are required." },
        { status: 400 }
      );
    }

    // Normalize email
    const cleanEmail = email.trim().toLowerCase();

    if (
      !cleanEmail ||
      cleanEmail.length > 254 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail) ||
      !password ||
      Buffer.byteLength(password, "utf8") > 72
    ) {
      return Response.json(
        { error: "Invalid login details." },
        { status: 400 }
      );
    }

    await connectDB();

    const user = await User.findOne({
      email: cleanEmail,
    });

    // Always perform password verification
    const passwordMatches = await bcrypt.compare(
      password,
      user ? user.password : dummyHash
    );

    // Generic authentication failure
    if (!user || !passwordMatches) {
      return Response.json(
        { error: INVALID_CREDENTIALS },
        { status: 401 }
      );
    }

    // Upgrade older password hashes to bcrypt cost 12
    if (bcrypt.getRounds(user.password) < 12) {
      const upgradedHash = await bcrypt.hash(password, 12);

      await User.updateOne(
        { _id: user._id, password: user.password },
        { $set: { password: upgradedHash } }
      );
    }

    // Create authenticated session
    const token = await createToken({
      id: user._id.toString(),
      name: user.name,
      role: user.role,
    });

    await setSessionCookie(token);

    return Response.json({
      message: "Logged in",
      role: user.role,
    });
  } catch {
    return Response.json(
      { error: "Unable to process login." },
      { status: 500 }
    );
  }
}
