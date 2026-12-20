import mongoose from "mongoose";

const LoginAttemptSchema = new mongoose.Schema({
  // "email:user@x.com" for lockouts, "ip:1.2.3.4:auth:<minute>" for rate limits
  key: { type: String, required: true, unique: true },
  kind: { type: String, enum: ["email", "ip"], required: true },
  count: { type: Number },
  lockedUntil: { type: Date },
  // MongoDB deletes the document automatically after this time (TTL index)
  expiresAt: { type: Date, required: true, index: { expireAfterSeconds: 0 } },
});

export default mongoose.models.LoginAttempt ||
  mongoose.model("LoginAttempt", LoginAttemptSchema);