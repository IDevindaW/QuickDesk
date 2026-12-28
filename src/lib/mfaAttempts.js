import mongoose from "mongoose";
import User from "@/models/User";

// Reserve one verification attempt per account in a five-minute window.
// Atomic updates prevent parallel requests from exceeding the budget.
// Call only after password/session verification.
export async function reserveMFAAttempt(userId) {
  const now = new Date();
  await User.updateOne(
    {
      _id: userId,
      $or: [
        { mfaAttemptWindowUntil: null },
        { mfaAttemptWindowUntil: mongoose.trusted({ $lte: now }) },
      ],
    },
    { $set: {
      mfaAttemptCount: 0,
      mfaAttemptWindowUntil: new Date(now.getTime() + 5 * 60 * 1000),
    } }
  );

  const result = await User.updateOne(
    {
      _id: userId,
      mfaAttemptWindowUntil: mongoose.trusted({ $gt: now }),
      mfaAttemptCount: mongoose.trusted({ $lt: 5 }),
    },
    { $inc: { mfaAttemptCount: 1 } }
  );
  return result.modifiedCount === 1;
}
