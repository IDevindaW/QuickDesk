import mongoose from "mongoose";

const TicketSchema = new mongoose.Schema(
  {
    title: { type: String, required: true, trim: true, minlength: 1, maxlength: 100 },
    description: { type: String, required: true, trim: true, minlength: 1, maxlength: 2000 },
    priority: { type: String, enum: ["low", "medium", "high"], default: "medium" },
    category: {
      type: String,
      enum: ["hardware", "software", "network", "account", "other"],
      default: "other",
    },
    status: { type: String, enum: ["open", "in-progress", "closed"], default: "open" },
    createdBy: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    createdByName: { type: String, trim: true, maxlength: 100 },
  },
  { timestamps: true }
);

export default mongoose.models.Ticket || mongoose.model("Ticket", TicketSchema);