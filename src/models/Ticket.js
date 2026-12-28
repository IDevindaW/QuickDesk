import mongoose from "mongoose";
import {
  TICKET_PRIORITIES,
  TICKET_CATEGORIES,
  TICKET_STATUSES,
  TICKET_TITLE_MAX_LENGTH,
  TICKET_DESCRIPTION_MAX_LENGTH,
} from "@/lib/ticketConstants";

const TicketSchema = new mongoose.Schema(
  {
    title: {
      type: String,
      required: true,
      trim: true,
      minlength: 1,
      maxlength: TICKET_TITLE_MAX_LENGTH,
    },
    description: {
      type: String,
      required: true,
      trim: true,
      minlength: 1,
      maxlength: TICKET_DESCRIPTION_MAX_LENGTH,
    },
    priority: { type: String, enum: TICKET_PRIORITIES, default: "medium" },
    category: {
      type: String,
      enum: TICKET_CATEGORIES,
      default: "other",
    },
    status: { type: String, enum: TICKET_STATUSES, default: "open" },
    createdBy: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    createdByName: { type: String, trim: true, maxlength: 100 },
  },
  { timestamps: true }
);

export default mongoose.models.Ticket || mongoose.model("Ticket", TicketSchema);