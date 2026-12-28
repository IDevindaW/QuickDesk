// Run only by the authorized database/project owner, in a development database.
// Usage: node --env-file=.env scripts/issue-admin-enrollment.mjs admin@example.test
import mongoose from "mongoose";
import bcrypt from "bcryptjs";
import { randomBytes, randomUUID } from "node:crypto";

const email = process.argv[2]?.trim().toLowerCase();
if (!email || !process.env.MONGODB_URI || !process.env.ADMIN_ENROLLMENT_DEV_DB) {
  console.error("Set ADMIN_ENROLLMENT_DEV_DB and MONGODB_URI, and provide the existing test admin email.");
  process.exit(1);
}

try {
  await mongoose.connect(process.env.MONGODB_URI);
  const db = mongoose.connection.db;
  if (db.databaseName !== process.env.ADMIN_ENROLLMENT_DEV_DB) {
    throw new Error("The connected database does not match ADMIN_ENROLLMENT_DEV_DB.");
  }

  const code = randomBytes(16).toString("hex");
  const hash = await bcrypt.hash(code, 12);
  const result = await db.collection("users").updateOne(
    { email, role: "admin", mfaEnabled: { $ne: true } },
    { $set: {
      adminEnrollmentId: randomUUID(),
      adminEnrollmentHash: hash,
      adminEnrollmentExpiresAt: new Date(Date.now() + 15 * 60 * 1000),
      mfaPendingSecret: null,
      mfaPendingExpiresAt: null,
      mfaPendingSessionId: null,
    } }
  );

  if (result.modifiedCount !== 1) {
    throw new Error("No existing unenrolled admin with that email was found.");
  }

  console.log("One-time admin enrollment code (expires in 15 minutes):");
  console.log(code);
  console.log("Give this only to the verified admin through a private channel.");
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
} finally {
  await mongoose.disconnect();
}
