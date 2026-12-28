import mongoose from "mongoose";

const UserSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: true,
      trim: true,
      minlength: 1,
      maxlength: 100,
    },

    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
      maxlength: 254,
    },

    password: {
      type: String,
      required: true,
    },

    role: {
      type: String,
      enum: ["user", "admin"],
      default: "user",
    },

    // Trusted one-time admin MFA enrollment authorization.
    adminEnrollmentId: { type: String, default: null, select: false },
    adminEnrollmentHash: { type: String, default: null, select: false },
    adminEnrollmentExpiresAt: { type: Date, default: null, select: false },

    // Bind pending setup to the authorized session.
    mfaPendingSessionId: { type: String, default: null, select: false },

    // Persistent second-factor attempt budget.
    mfaAttemptCount: { type: Number, default: 0, select: false },
    mfaAttemptWindowUntil: { type: Date, default: null, select: false },

    // MFA fields
    mfaEnabled: {
      type: Boolean,
      default: false,
    },

    mfaSecret: {
      type: String,
      default: null,
      select: false,
    },

    mfaPendingSecret: {
      type: String,
      default: null,
      select: false,
    },

    mfaPendingExpiresAt: {
      type: Date,
      default: null,
      select: false,
    },

    recoveryCodeHashes: {
      type: [String],
      default: [],
      select: false,
    },

    mfaLastUsedStep: {
      type: Number,
      default: null,
      select: false,
    },

    mfaEnabledAt: {
      type: Date,
      default: null,
    },
  },
  { timestamps: true }
);

export default mongoose.models.User ||
  mongoose.model("User", UserSchema);
